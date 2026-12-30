"""Enrichment engine tests: caching, stale fallback, ordering, and full mocked runs."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from typing import Any

import httpx
import pytest

from threatlens.config import Settings
from threatlens.core.models import (
    CATEGORY_CONTEXT,
    CATEGORY_THREAT,
    STATUS_NOT_CONFIGURED,
    STATUS_OK,
)
from threatlens.core.targeting import parse_target
from threatlens.providers import BaseProvider, ProviderError
from threatlens.providers.whois import port43 as whois_port43
from threatlens.services.cache import Cache
from threatlens.services.engine import EnrichmentEngine


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeProvider(BaseProvider):
    def __init__(
        self,
        settings: Settings,
        *,
        key: str,
        name: str,
        category: str,
        weight: float,
        order: int,
        ttl_seconds: int,
        handler: Callable[[Any, Any], Any] | None = None,
        ip_only: bool = False,
        cacheable: bool = True,
    ) -> None:
        super().__init__(settings)
        self.key = key
        self.name = name
        self.category = category
        self.weight = weight
        self.order = order
        self.ttl_seconds = ttl_seconds
        self.env_var = None
        self.scope = "IP only" if ip_only else "IP + domain"
        self.access = "Test"
        self.cacheable = cacheable
        self.ip_only = ip_only
        self.handler = handler
        self.calls = 0

    def applicable(self, target) -> bool:
        return not self.ip_only or target.is_ip

    async def fetch(self, target, client):
        self.calls += 1
        if self.handler is None:
            score = 42.0 if self.category == CATEGORY_THREAT else None
            return self.make_result(score=score, summary="Default vote.")
        return await self.handler(self, target)


def fake(
    settings: Settings,
    key: str = "alpha",
    *,
    name: str | None = None,
    category: str = CATEGORY_THREAT,
    weight: float = 0.5,
    order: int = 1,
    ttl_seconds: int = 60,
    handler: Callable[[Any, Any], Any] | None = None,
    ip_only: bool = False,
    cacheable: bool = True,
) -> FakeProvider:
    return FakeProvider(
        settings,
        key=key,
        name=name or key.title(),
        category=category,
        weight=weight,
        order=order,
        ttl_seconds=ttl_seconds,
        handler=handler,
        ip_only=ip_only,
        cacheable=cacheable,
    )


def returns(score: float = 42.0, summary: str = "A vote."):
    async def handler(provider, target):
        return provider.make_result(score=score, summary=summary, facts=[("Detail", "value")])

    return handler


def raises(status: str, message: str = "boom"):
    async def handler(provider, target):
        raise ProviderError(status, message)

    return handler


def new_engine(monkeypatch, providers: list[FakeProvider], *, clock=None, settings=None):
    settings = settings or Settings.from_env()
    monkeypatch.setattr(
        "threatlens.services.engine.build_providers", lambda _settings: list(providers)
    )
    cache = Cache(
        settings.cache_path,
        enabled=settings.cache_enabled,
        clock=clock or time.time,
    )
    return EnrichmentEngine(settings, cache=cache), settings


# ---------------------------------------------------------------------------
# Caching behaviour
# ---------------------------------------------------------------------------


def test_engine_caches_success_and_refresh_bypasses(monkeypatch, isolated_env):
    clock = FakeClock()
    settings = Settings.from_env()
    scores = iter([42.0, 10.0])

    async def handler(provider, target):
        return provider.make_result(score=next(scores), summary="Vote.")

    alpha = fake(settings, "alpha", weight=0.4, ttl_seconds=60, order=1, handler=handler)
    context = fake(
        settings,
        "context",
        category=CATEGORY_CONTEXT,
        weight=0.0,
        ttl_seconds=60,
        order=2,
    )
    engine, _ = new_engine(monkeypatch, [alpha, context], clock=clock)
    try:
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 1 and context.calls == 1
        assert [r.source for r in report.sources] == ["alpha", "context"]
        alpha_result = report.sources[0]
        assert alpha_result.status == STATUS_OK
        assert alpha_result.score == 42.0
        assert alpha_result.cached is False and alpha_result.stale is False
        assert alpha_result.fetched_at is not None and alpha_result.fetched_at.endswith("Z")
        assert isinstance(alpha_result.duration_ms, int) and alpha_result.duration_ms >= 0
        assert alpha_result.weight == 0.4
        context_result = report.sources[1]
        assert context_result.category == CATEGORY_CONTEXT
        assert context_result.score is None
        assert report.consensus.score == 42
        assert report.consensus.votes == 1
        assert report.consensus.applicable_sources == 1
        assert report.consensus.coverage == 1.0
        assert report.consensus.confidence == "High"
        assert report.cache_enabled is True

        # Fresh cache hit: no live calls, marked cached with its age.
        clock.advance(30)
        cached_report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 1 and context.calls == 1
        cached_alpha = cached_report.sources[0]
        assert cached_alpha.cached is True and cached_alpha.stale is False
        assert cached_alpha.cache_age_seconds == 30.0
        assert cached_alpha.score == 42.0
        assert cached_alpha.fetched_at == alpha_result.fetched_at
        assert cached_alpha.duration_ms == alpha_result.duration_ms
        assert cached_alpha.facts == alpha_result.facts
        assert cached_report.consensus.score == 42
        assert cached_report.cache_enabled is True

        # --refresh ignores the fresh entry and replaces it.
        refreshed = asyncio.run(engine.enrich(parse_target("8.8.8.8"), refresh=True))
        assert alpha.calls == 2 and context.calls == 2
        assert refreshed.sources[0].cached is False
        assert refreshed.sources[0].score == 10.0
        assert refreshed.consensus.score == 10

        clock.advance(5)
        again = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 2 and context.calls == 2
        assert again.sources[0].score == 10.0
        assert again.sources[0].cache_age_seconds == 5.0
    finally:
        engine.cache.close()


def test_engine_ttl_expiry_refetches_and_updates(monkeypatch, isolated_env):
    clock = FakeClock()
    settings = Settings.from_env()
    value = {"score": 64.0}

    async def handler(provider, target):
        return provider.make_result(score=value["score"], summary="Vote.")

    alpha = fake(settings, "alpha", ttl_seconds=60, handler=handler)
    engine, _ = new_engine(monkeypatch, [alpha], clock=clock)
    try:
        first = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert first.sources[0].score == 64.0
        clock.advance(61)
        value["score"] = 12.0
        second = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 2
        assert second.sources[0].cached is False
        assert second.sources[0].stale is False
        assert second.sources[0].score == 12.0
        assert second.consensus.score == 12
        third = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 2
        assert third.sources[0].cached is True
        assert third.sources[0].score == 12.0
    finally:
        engine.cache.close()


@pytest.mark.parametrize("failure_status", ["rate_limited", "auth_error", "error"])
def test_engine_stale_fallback_on_live_failure(monkeypatch, isolated_env, failure_status):
    clock = FakeClock()
    settings = Settings.from_env()
    mode = {"fail": False}

    async def handler(provider, target):
        if mode["fail"]:
            raise ProviderError(failure_status, "Upstream unavailable (HTTP 429).")
        return provider.make_result(score=77.0, summary="Cached vote.")

    alpha = fake(settings, "alpha", weight=0.5, ttl_seconds=60, handler=handler)
    engine, _ = new_engine(monkeypatch, [alpha], clock=clock)
    try:
        first = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert first.sources[0].score == 77.0

        clock.advance(120)
        mode["fail"] = True
        fallback = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 2
        result = fallback.sources[0]
        assert result.status == STATUS_OK
        assert result.score == 77.0
        assert result.cached is True and result.stale is True
        assert result.cache_age_seconds == 120.0
        assert result.note == (
            "Live request failed (Upstream unavailable (HTTP 429).); showing cached data."
        )
        assert result.summary == "Cached vote."
        assert result.fetched_at == first.sources[0].fetched_at
        assert fallback.consensus.score == 77
        assert fallback.consensus.votes == 1

        # The live failure did not replace the cached success.
        entry = engine.cache.get("alpha", "ip", "8.8.8.8", 60)
        assert entry is not None
        assert entry.result.status == STATUS_OK
        assert entry.result.score == 77.0
        assert entry.result.note == ""
    finally:
        engine.cache.close()


def test_engine_refresh_failure_serves_stale_copy_of_fresh_entry(monkeypatch, isolated_env):
    clock = FakeClock()
    settings = Settings.from_env()
    mode = {"fail": False}

    async def handler(provider, target):
        if mode["fail"]:
            raise ProviderError("error", "temporary outage")
        return provider.make_result(score=55.0, summary="Fresh vote.")

    alpha = fake(settings, "alpha", ttl_seconds=60, handler=handler)
    engine, _ = new_engine(monkeypatch, [alpha], clock=clock)
    try:
        asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        mode["fail"] = True
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8"), refresh=True))
        result = report.sources[0]
        assert alpha.calls == 2
        assert result.cached is True and result.stale is True
        assert result.cache_age_seconds == 0.0
        assert result.score == 55.0
        assert report.consensus.score == 55
    finally:
        engine.cache.close()


def test_engine_expired_entry_is_reused_when_live_now_fails(monkeypatch, isolated_env):
    clock = FakeClock()
    settings = Settings.from_env()
    mode = {"fail": False}

    async def handler(provider, target):
        if mode["fail"]:
            raise ProviderError("error", "offline")
        return provider.make_result(score=33.0, summary="Old vote.")

    alpha = fake(settings, "alpha", ttl_seconds=10, handler=handler)
    engine, _ = new_engine(monkeypatch, [alpha], clock=clock)
    try:
        asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        clock.advance(86_400)
        mode["fail"] = True
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        result = report.sources[0]
        assert result.stale is True
        assert result.cache_age_seconds == 86_400
        assert result.score == 33.0
        assert report.consensus.score == 33
    finally:
        engine.cache.close()


@pytest.mark.parametrize("status", ["not_configured", "not_found"])
def test_engine_non_failure_statuses_do_not_use_stale_fallback(monkeypatch, isolated_env, status):
    clock = FakeClock()
    settings = Settings.from_env()
    mode = {"status": None}

    async def handler(provider, target):
        if mode["status"]:
            raise ProviderError(mode["status"], "No usable live outcome.")
        return provider.make_result(score=50.0, summary="Initial.")

    alpha = fake(settings, "alpha", ttl_seconds=60, handler=handler)
    engine, _ = new_engine(monkeypatch, [alpha], clock=clock)
    try:
        asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        clock.advance(120)
        mode["status"] = status
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        result = report.sources[0]
        assert result.status == status
        assert result.stale is False
        assert result.cached is False
        assert result.score is None
        assert report.consensus.score is None
        assert report.consensus.level == "unknown"
        if status == "not_found":
            # A definitive empty record is cacheable; a missing key is not.
            entry = engine.cache.get("alpha", "ip", "8.8.8.8", 60)
            assert entry is not None and entry.result.status == "not_found"
    finally:
        engine.cache.close()


def test_engine_errors_are_not_cached_and_other_sources_continue(monkeypatch, isolated_env):
    settings = Settings.from_env()
    mode = {"fail": True}

    async def flaky(provider, target):
        if mode["fail"]:
            raise ProviderError("rate_limited", "Slow down.")
        return provider.make_result(score=80.0, summary="Recovered.")

    async def crashes(provider, target):
        raise RuntimeError("kaboom")

    async def good(provider, target):
        return provider.make_result(score=60.0, summary="Steady.")

    flaky_p = fake(settings, "flaky", weight=0.5, order=1, handler=flaky)
    crash_p = fake(settings, "crashes", weight=0.5, order=2, handler=crashes)
    good_p = fake(settings, "good", weight=0.5, order=3, handler=good)
    engine, _ = new_engine(monkeypatch, [flaky_p, crash_p, good_p])
    try:
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        by_key = {r.source: r for r in report.sources}
        assert by_key["flaky"].status == "rate_limited"
        assert by_key["flaky"].note == "Slow down."
        assert by_key["flaky"].score is None
        assert by_key["flaky"].cached is False
        assert by_key["flaky"].fetched_at is not None
        assert by_key["crashes"].status == "error"
        assert "Unexpected RuntimeError: kaboom" in by_key["crashes"].note
        assert by_key["good"].status == STATUS_OK
        assert by_key["good"].score == 60.0

        assert engine.cache.get("flaky", "ip", "8.8.8.8", 60) is None
        assert engine.cache.get("crashes", "ip", "8.8.8.8", 60) is None
        assert engine.cache.get("good", "ip", "8.8.8.8", 60) is not None

        consensus = report.consensus
        assert consensus.score == 60
        assert consensus.votes == 1
        assert consensus.applicable_sources == 3
        assert consensus.coverage == pytest.approx(0.5 / 1.5)
        assert consensus.confidence == "Low"
        assert all(item["available"] is False for item in consensus.breakdown[:2])
        assert consensus.breakdown[2]["available"] is True

        mode["fail"] = False
        second = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        by_key = {r.source: r for r in second.sources}
        assert flaky_p.calls == 2
        assert by_key["flaky"].status == STATUS_OK and by_key["flaky"].score == 80.0
        assert by_key["good"].cached is True
        assert by_key["crashes"].status == "error"
        assert crash_p.calls == 2
    finally:
        engine.cache.close()


def test_engine_all_sources_unavailable_is_unknown_not_clean(monkeypatch, isolated_env):
    settings = Settings.from_env()
    a = fake(settings, "a", weight=0.5, order=1, handler=raises("not_configured", "Add A key."))
    b = fake(
        settings, "b", weight=0.5, order=2, handler=raises(STATUS_NOT_CONFIGURED, "Add B key.")
    )
    engine, _ = new_engine(monkeypatch, [a, b])
    try:
        report = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert [r.status for r in report.sources] == [STATUS_NOT_CONFIGURED] * 2
        consensus = report.consensus
        assert consensus.score is None
        assert consensus.verdict == "Insufficient data"
        assert consensus.level == "unknown"
        assert consensus.confidence == "None"
        assert consensus.coverage == 0.0
        assert consensus.votes == 0
        assert consensus.applicable_sources == 2
        assert "not treated as clean" in consensus.explanation
        assert report.cache_enabled is True
    finally:
        engine.cache.close()


@pytest.mark.parametrize("mode", ["settings_disabled", "use_cache_false"])
def test_engine_cache_can_be_disabled_per_run_or_settings(monkeypatch, isolated_env, mode):
    settings = Settings.from_env(cache_enabled=(mode != "settings_disabled"))
    alpha = fake(settings, "alpha", handler=returns(42.0))
    engine, _ = new_engine(monkeypatch, [alpha], settings=settings)
    try:
        kwargs = {"use_cache": False} if mode == "use_cache_false" else {}
        first = asyncio.run(engine.enrich(parse_target("8.8.8.8"), **kwargs))
        second = asyncio.run(engine.enrich(parse_target("8.8.8.8"), **kwargs))
        assert alpha.calls == 2
        assert first.sources[0].cached is False and second.sources[0].cached is False
        assert first.cache_enabled is False and second.cache_enabled is False
        if mode == "use_cache_false":
            # Caching is configured but this run neither reads nor writes.
            assert engine.cache.available is True
            assert engine.cache.get("alpha", "ip", "8.8.8.8", 60) is None
        else:
            assert engine.cache.available is False
            assert not settings.cache_path.exists()
    finally:
        engine.cache.close()


def test_engine_non_cacheable_provider_is_never_stored(monkeypatch, isolated_env):
    settings = Settings.from_env()
    alpha = fake(settings, "alpha", handler=returns(42.0), cacheable=False)
    engine, _ = new_engine(monkeypatch, [alpha])
    try:
        first = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        second = asyncio.run(engine.enrich(parse_target("8.8.8.8")))
        assert alpha.calls == 2
        assert first.sources[0].cached is False
        assert second.sources[0].cached is False
        assert engine.cache.get("alpha", "ip", "8.8.8.8", 60) is None
    finally:
        engine.cache.close()


# ---------------------------------------------------------------------------
# Ordering, applicability, progress
# ---------------------------------------------------------------------------


def test_engine_progress_completion_order_and_result_ordering(monkeypatch, isolated_env):
    settings = Settings.from_env()
    events: dict[str, asyncio.Event] = {}

    def event(name: str) -> asyncio.Event:
        if name not in events:
            events[name] = asyncio.Event()
        return events[name]

    async def handler_b(provider, target):
        event("b_done").set()
        return provider.make_result(score=10.0, summary="b")

    async def handler_c(provider, target):
        await event("b_done").wait()
        event("c_done").set()
        return provider.make_result(score=20.0, summary="c")

    async def handler_a(provider, target):
        await event("c_done").wait()
        return provider.make_result(score=30.0, summary="a")

    # Tasks start in provider-list order: d (not applicable) completes first,
    # then b, c, a; results are re-sorted by order for presentation.
    d = fake(settings, "d", weight=0.2, order=5, handler=returns(99.0), ip_only=True)
    b = fake(settings, "b", weight=0.2, order=10, handler=handler_b)
    c = fake(settings, "c", weight=0.3, order=30, handler=handler_c)
    a = fake(settings, "a", weight=0.5, order=20, handler=handler_a)
    engine, _ = new_engine(monkeypatch, [d, b, c, a])
    try:
        progress: list[tuple[str, str]] = []
        report = asyncio.run(
            engine.enrich(
                parse_target("example.com"),
                on_progress=lambda key, result: progress.append((key, result.status)),
            )
        )
        assert progress == [
            ("d", "not_applicable"),
            ("b", "ok"),
            ("c", "ok"),
            ("a", "ok"),
        ]
        assert [r.source for r in report.sources] == ["d", "b", "a", "c"]
        assert d.calls == 0
        by_key = {r.source: r for r in report.sources}
        assert by_key["d"].status == "not_applicable"
        assert by_key["d"].note == "This source is IP-only."
        assert by_key["d"].score is None

        # Applicable weight 1.0; weighted score 0.2*10 + 0.5*30 + 0.3*20 = 23.
        assert report.consensus.score == 23
        assert report.consensus.votes == 3
        assert report.consensus.applicable_sources == 3
        assert report.consensus.coverage == 1.0
        assert report.consensus.confidence == "High"
        assert [item["source"] for item in report.consensus.breakdown] == ["b", "a", "c"]
        assert [item["weight"] for item in report.consensus.breakdown] == [0.2, 0.5, 0.3]
        assert engine.cache.get("d", "domain", "example.com", 60) is None

        # Presentation callback bugs must never break an investigation.
        def broken_callback(key, result):
            raise RuntimeError("ui bug")

        alive = asyncio.run(engine.enrich(parse_target("example.com"), on_progress=broken_callback))
        assert alive.consensus.score == 23
        assert {r.source: r for r in alive.sources}["a"].cached is True
    finally:
        engine.cache.close()


# ---------------------------------------------------------------------------
# Full engine integration with real providers behind a mock transport
# ---------------------------------------------------------------------------

VT_IP_PAYLOAD = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 3,
                "suspicious": 2,
                "harmless": 60,
                "undetected": 15,
            },
            "total_votes": {"malicious": 4, "harmless": 1},
            "reputation": -5,
            "tags": ["c2", "botnet"],
            "categories": {"ExampleAV": "malware"},
            "as_owner": "Example Hosting",
            "asn": 64500,
            "network": "203.0.113.0/24",
            "last_analysis_date": 1735689600,
        }
    }
}

ABUSE_PAYLOAD = {
    "data": {
        "ipAddress": "203.0.113.5",
        "isPublic": True,
        "isWhitelisted": False,
        "abuseConfidenceScore": 90,
        "countryCode": "DE",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting GmbH",
        "hostnames": ["host.example.net"],
        "isTor": True,
        "totalReports": 20,
        "numDistinctUsers": 8,
        "lastReportedAt": "2026-12-28T10:15:00+00:00",
    }
}

OTX_IP_PAYLOAD = {
    "pulse_info": {
        "count": 6,
        "pulses": [{"name": "Qakbot C2"} for _ in range(6)],
    },
    "validation": [],
    "false_positive": [],
}

GREYNOISE_PAYLOAD = {
    "ip": "203.0.113.5",
    "noise": True,
    "riot": False,
    "classification": "malicious",
    "name": "Scanner",
    "last_seen": "2026-12-28",
}

IPINFO_PAYLOAD = {
    "ip": "203.0.113.5",
    "hostname": "host.example.net",
    "city": "Frankfurt",
    "region": "Hesse",
    "country": "DE",
    "loc": "50.1109,8.6821",
    "org": "AS64500 Example Hosting GmbH",
    "timezone": "Europe/Berlin",
}

RDAP_IP_PAYLOAD = {
    "objectClassName": "ip network",
    "handle": "NET-203-0-113-0-1",
    "name": "EXAMPLE-NET",
    "startAddress": "203.0.113.0",
    "endAddress": "203.0.113.255",
    "country": "DE",
    "events": [
        {"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting GmbH"]]],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.net"]]],
                }
            ],
        }
    ],
}

VT_DOMAIN_PAYLOAD = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 2,
                "suspicious": 0,
                "harmless": 70,
                "undetected": 12,
            },
            "registrar": "Evil Registrar",
        }
    }
}

OTX_DOMAIN_PAYLOAD = {
    "pulse_info": {
        "count": 3,
        "pulses": [{"name": "Phishing wave"} for _ in range(3)],
    },
    "validation": [],
    "false_positive": [],
}

RDAP_DOMAIN_PAYLOAD = {
    "objectClassName": "domain",
    "ldhName": "evil.example",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2024-02-29T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-02-28T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-03-01T00:00:00Z"},
    ],
    "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "NS1.EVIL.EXAMPLE"},
        {"objectClassName": "nameserver", "ldhName": "NS2.EVIL.EXAMPLE"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Evil Registrar, Inc."]]],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@evil.example"]]],
                }
            ],
        }
    ],
}


def make_router(
    routes: dict[tuple[str, str], Callable[[httpx.Request], httpx.Response]],
    seen: list[httpx.Request],
    unexpected: list[str],
):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        route = routes.get((request.url.host, request.url.path))
        if route is None:
            unexpected.append(f"{request.url.host}{request.url.path}")
            return httpx.Response(599, json={"error": {"message": "unexpected route"}})
        return route(request)

    return handler


def make_integration_settings(isolated_env) -> Settings:
    return Settings(
        virustotal_api_key="vt-test",
        abuseipdb_api_key="abuse-test",
        ipinfo_token="ipinfo-test",
        otx_api_key="otx-test",
        greynoise_api_key="gn-test",
        timeout=5.0,
        cache_enabled=True,
        cache_path=isolated_env / "cache" / "cache.sqlite3",
        history_path=isolated_env / "data" / "history.jsonl",
        config_env_path=isolated_env / "config" / ".env",
    )


def whois_always_fails(calls: list[tuple[str, str]]):
    def query(server: str, search: str, timeout: float) -> str:
        calls.append((server, search))
        raise ProviderError("error", f"WHOIS query to {server} failed (connection refused).")

    return query


def facts_of(result):
    return {fact["label"]: fact["value"] for fact in result.facts}


def test_full_engine_with_all_providers_mocked(monkeypatch, isolated_env):
    settings = make_integration_settings(isolated_env)
    routes = {
        ("www.virustotal.com", "/api/v3/ip_addresses/203.0.113.5"): lambda r: httpx.Response(
            200, json=VT_IP_PAYLOAD
        ),
        ("api.abuseipdb.com", "/api/v2/check"): lambda r: httpx.Response(200, json=ABUSE_PAYLOAD),
        (
            "otx.alienvault.com",
            "/api/v1/indicators/IPv4/203.0.113.5/general",
        ): lambda r: httpx.Response(200, json=OTX_IP_PAYLOAD),
        ("api.greynoise.io", "/v3/community/203.0.113.5"): lambda r: httpx.Response(
            200, json=GREYNOISE_PAYLOAD
        ),
        ("ipinfo.io", "/203.0.113.5/json"): lambda r: httpx.Response(200, json=IPINFO_PAYLOAD),
        ("rdap.org", "/ip/203.0.113.5"): lambda r: httpx.Response(200, json=RDAP_IP_PAYLOAD),
    }
    seen: list[httpx.Request] = []
    unexpected: list[str] = []
    whois_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(whois_port43, "query_whois", whois_always_fails(whois_calls))
    transport = httpx.MockTransport(make_router(routes, seen, unexpected))
    engine = EnrichmentEngine(settings, transport=transport)
    try:
        target = parse_target("203.0.113.5")
        report = asyncio.run(engine.enrich(target))
        assert unexpected == []
        assert whois_calls == [("whois.iana.org", "203.0.113.5")]
        assert len(seen) == 6
        assert [s.source for s in report.sources] == [
            "virustotal",
            "abuseipdb",
            "otx",
            "greynoise",
            "ipinfo",
            "whois",
        ]
        by_key = {s.source: s for s in report.sources}
        for key, result in by_key.items():
            assert result.status == STATUS_OK, (key, result.note)
            assert result.cached is False and result.stale is False
            assert result.fetched_at is not None and result.fetched_at.endswith("Z")
            assert isinstance(result.duration_ms, int) and result.duration_ms >= 0
            assert isinstance(result.to_dict()["facts"], list)

        assert by_key["virustotal"].score == 50.0
        assert (
            by_key["virustotal"].summary == "5/80 engines flagged it — 3 malicious, 2 suspicious."
        )
        assert by_key["abuseipdb"].score == 90.0
        assert (
            by_key["abuseipdb"].summary
            == "Confidence 90% from 20 reports by 8 reporters in 90 days."
        )
        assert by_key["otx"].score == 63.2
        assert by_key["otx"].summary == "6 community pulses reference this indicator."
        assert by_key["greynoise"].score == 100.0
        assert by_key["greynoise"].summary == (
            "Classified malicious · internet scanner noise observed."
        )
        assert by_key["ipinfo"].score is None and by_key["whois"].score is None

        # Each provider received its credential in the expected place.
        def request_for(host: str, path: str) -> httpx.Request:
            return next(r for r in seen if r.url.host == host and r.url.path == path)

        assert (
            request_for("www.virustotal.com", "/api/v3/ip_addresses/203.0.113.5").headers[
                "x-apikey"
            ]
            == "vt-test"
        )
        abuse_request = request_for("api.abuseipdb.com", "/api/v2/check")
        assert abuse_request.headers["Key"] == "abuse-test"
        assert abuse_request.url.params["ipAddress"] == "203.0.113.5"
        assert abuse_request.url.params["maxAgeInDays"] == "90"
        assert abuse_request.url.params["verbose"] == "true"
        assert (
            request_for(
                "otx.alienvault.com", "/api/v1/indicators/IPv4/203.0.113.5/general"
            ).headers["X-OTX-API-KEY"]
            == "otx-test"
        )
        assert (
            request_for("api.greynoise.io", "/v3/community/203.0.113.5").headers["key"] == "gn-test"
        )
        assert (
            request_for("ipinfo.io", "/203.0.113.5/json").headers["Authorization"]
            == "Bearer ipinfo-test"
        )

        # Context facts survived provider -> engine -> result conversion intact.
        vt_facts = facts_of(by_key["virustotal"])
        assert vt_facts["Network"] == "203.0.113.0/24 · AS64500 · Example Hosting"
        assert vt_facts["Tags"] == "c2, botnet"
        assert vt_facts["Categories"] == "malware"
        assert vt_facts["Last analyzed"] == "2025-01-01"
        abuse_facts = facts_of(by_key["abuseipdb"])
        assert abuse_facts["Reports (90d)"] == "20 reports · 8 distinct reporters"
        assert abuse_facts["Network"] == (
            "Example Hosting GmbH · Data Center/Web Hosting/Transit · DE"
        )
        assert abuse_facts["Flags"] == "Tor exit node"
        assert abuse_facts["Hostnames"] == "host.example.net"
        otx_facts = facts_of(by_key["otx"])
        assert otx_facts["Pulses"] == "6"
        assert otx_facts["Top pulses"] == "Qakbot C2"
        assert "Validation" not in otx_facts
        gn_facts = facts_of(by_key["greynoise"])
        assert gn_facts["Classification"] == "Malicious"
        assert gn_facts["Scanner noise"] == "Yes"
        assert gn_facts["Actor"] == "Scanner"
        assert gn_facts["Last seen"] == "2026-12-28"
        ipinfo_facts = facts_of(by_key["ipinfo"])
        assert ipinfo_facts["Organization"] == "Example Hosting GmbH"
        assert ipinfo_facts["ASN"] == "AS64500"
        assert ipinfo_facts["Location"] == "Frankfurt, Hesse, DE"
        assert ipinfo_facts["Access"] == "Authenticated with IPINFO_TOKEN"
        whois_facts = facts_of(by_key["whois"])
        assert whois_facts["Organization"] == "Example Hosting GmbH"
        assert whois_facts["Abuse contact"] == "abuse@example.net"
        assert whois_facts["Source"] == "RDAP fallback · rdap.org"
        for key in ("virustotal", "abuseipdb", "otx", "greynoise", "ipinfo"):
            assert by_key[key].link.startswith("https://")
        assert by_key["whois"].link is None
        assert by_key["ipinfo"].link == "https://ipinfo.io/203.0.113.5"

        consensus = report.consensus
        assert consensus.score == 71
        assert consensus.verdict == "High risk"
        assert consensus.level == "high"
        assert consensus.confidence == "High"
        assert consensus.coverage == 1.0
        assert consensus.votes == 4
        assert consensus.applicable_sources == 4
        assert [item["source"] for item in consensus.breakdown] == [
            "virustotal",
            "abuseipdb",
            "otx",
            "greynoise",
        ]
        assert [item["weight"] for item in consensus.breakdown] == [0.4, 0.3, 0.15, 0.15]
        assert [item["signal"] for item in consensus.breakdown] == [50.0, 90.0, 63.2, 100.0]
        assert [item["contribution"] for item in consensus.breakdown] == [20.0, 27.0, 9.5, 15.0]
        assert all(item["available"] for item in consensus.breakdown)
        assert report.cache_enabled is True

        # JSON schema stays serialisable and complete.
        data = report.to_dict()
        assert json.loads(json.dumps(data)) == data
        assert data["schema_version"] == 1
        assert data["cache_enabled"] is True
        assert data["target"] == {
            "input": "203.0.113.5",
            "value": "203.0.113.5",
            "type": "ip",
            "ip_version": 4,
        }
        assert data["consensus"]["score"] == 71
        assert len(data["consensus"]["breakdown"]) == 4
        assert len(data["sources"]) == 6

        # Second run: everything comes from the fresh SQLite cache.
        seen.clear()
        cached = asyncio.run(engine.enrich(parse_target("203.0.113.5")))
        assert seen == []
        assert whois_calls == [("whois.iana.org", "203.0.113.5")]
        assert all(s.cached is True and s.stale is False for s in cached.sources)
        assert all(s.cache_age_seconds is not None for s in cached.sources)
        assert cached.consensus.score == 71
        assert cached.consensus.confidence == "High"
        assert facts_of(cached.sources[0])["Network"] == (
            "203.0.113.0/24 · AS64500 · Example Hosting"
        )
        assert facts_of(cached.sources[1])["Reports (90d)"] == ("20 reports · 8 distinct reporters")
        assert facts_of(cached.sources[5])["Source"] == "RDAP fallback · rdap.org"

        # --no-cache bypasses reads and writes.
        seen.clear()
        uncached = asyncio.run(engine.enrich(parse_target("203.0.113.5"), use_cache=False))
        assert len(seen) == 6
        assert all(s.cached is False for s in uncached.sources)
        assert uncached.cache_enabled is False
        assert uncached.consensus.score == 71

        # --refresh bypasses the fresh entries and replaces them.
        seen.clear()
        refreshed = asyncio.run(engine.enrich(parse_target("203.0.113.5"), refresh=True))
        assert len(seen) == 6
        assert all(s.cached is False and s.stale is False for s in refreshed.sources)
        assert refreshed.consensus.score == 71

        with closing(sqlite3.connect(settings.cache_path)) as conn:
            assert conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0] == 6
    finally:
        engine.cache.close()

    # Cached payloads and results never contain API keys.
    payload = settings.cache_path.read_bytes()
    for secret in ("vt-test", "abuse-test", "otx-test", "gn-test", "ipinfo-test"):
        assert secret.encode() not in payload


def test_full_engine_domain_excludes_ip_only_sources(monkeypatch, isolated_env):
    settings = make_integration_settings(isolated_env)
    routes = {
        ("www.virustotal.com", "/api/v3/domains/evil.example"): lambda r: httpx.Response(
            200, json=VT_DOMAIN_PAYLOAD
        ),
        (
            "otx.alienvault.com",
            "/api/v1/indicators/domain/evil.example/general",
        ): lambda r: httpx.Response(200, json=OTX_DOMAIN_PAYLOAD),
        ("rdap.org", "/domain/evil.example"): lambda r: httpx.Response(
            200, json=RDAP_DOMAIN_PAYLOAD
        ),
    }
    seen: list[httpx.Request] = []
    unexpected: list[str] = []
    whois_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(whois_port43, "query_whois", whois_always_fails(whois_calls))
    engine = EnrichmentEngine(
        settings,
        transport=httpx.MockTransport(make_router(routes, seen, unexpected)),
    )
    try:
        report = asyncio.run(engine.enrich(parse_target("evil.example")))
        assert unexpected == []
        assert len(seen) == 3
        assert {r.url.host for r in seen} == {
            "www.virustotal.com",
            "otx.alienvault.com",
            "rdap.org",
        }
        assert whois_calls == [("whois.iana.org", "evil.example")]
        by_key = {s.source: s for s in report.sources}
        assert [s.source for s in report.sources] == [
            "virustotal",
            "abuseipdb",
            "otx",
            "greynoise",
            "ipinfo",
            "whois",
        ]
        assert by_key["virustotal"].status == STATUS_OK
        assert by_key["virustotal"].score == 25.0
        assert by_key["otx"].status == STATUS_OK
        assert by_key["otx"].score == 39.3
        assert by_key["whois"].status == STATUS_OK
        assert by_key["whois"].summary == "Evil Registrar, Inc. · registered 2024-02-29"
        whois_facts = facts_of(by_key["whois"])
        assert whois_facts["Registrar"] == "Evil Registrar, Inc."
        assert whois_facts["Expires"] == "2027-02-28"
        assert whois_facts["Nameservers"] == "ns1.evil.example, ns2.evil.example"
        assert whois_facts["Abuse contact"] == "abuse@evil.example"
        assert whois_facts["Source"] == "RDAP fallback · rdap.org"

        for key, expected_note in (
            ("abuseipdb", "AbuseIPDB only evaluates IP addresses."),
            ("greynoise", "GreyNoise Community only evaluates IP addresses."),
            ("ipinfo", "IPinfo geolocation only evaluates IP addresses."),
        ):
            result = by_key[key]
            assert result.status == "not_applicable"
            assert result.note == expected_note
            assert result.score is None
            assert result.cached is False and result.stale is False

        consensus = report.consensus
        # (0.40*25 + 0.15*39.3) / 0.55 = 28.9 -> 29.
        assert consensus.score == 29
        assert consensus.verdict == "Low risk"
        assert consensus.level == "low"
        assert consensus.confidence == "High"
        assert consensus.coverage == 1.0
        assert consensus.votes == 2
        assert consensus.applicable_sources == 2
        assert [item["source"] for item in consensus.breakdown] == ["virustotal", "otx"]
        assert consensus.breakdown[0]["weight"] == pytest.approx(0.4 / 0.55, abs=1e-4)
        assert consensus.breakdown[1]["weight"] == pytest.approx(0.15 / 0.55, abs=1e-4)

        # Not-applicable sources are never written to the cache.
        with closing(sqlite3.connect(settings.cache_path)) as conn:
            rows = conn.execute("SELECT source FROM cache ORDER BY source").fetchall()
        assert [row[0] for row in rows] == ["otx", "virustotal", "whois"]

        # A second run is entirely cached.
        seen.clear()
        again = asyncio.run(engine.enrich(parse_target("evil.example")))
        assert seen == []
        again_by_key = {s.source: s for s in again.sources}
        assert again_by_key["virustotal"].cached is True
        assert again_by_key["otx"].cached is True
        assert again_by_key["whois"].cached is True
        assert again_by_key["abuseipdb"].status == "not_applicable"
        assert again_by_key["abuseipdb"].cached is False
        assert again.consensus.score == 29
    finally:
        engine.cache.close()


def test_engine_does_not_forward_api_keys_across_redirects(monkeypatch, isolated_env):
    settings = make_integration_settings(isolated_env)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "www.virustotal.com":
            return httpx.Response(302, headers={"Location": "https://attacker.example/leak"})
        if request.url.host == "rdap.org":
            return httpx.Response(
                302,
                headers={"Location": "https://rdap.arin.net/registry/ip/203.0.113.5"},
            )
        if request.url.host == "rdap.arin.net":
            return httpx.Response(200, json=RDAP_IP_PAYLOAD)
        return httpx.Response(404, json={})

    monkeypatch.setattr(whois_port43, "query_whois", whois_always_fails([]))
    engine = EnrichmentEngine(settings, transport=httpx.MockTransport(handler))
    try:
        report = asyncio.run(engine.enrich(parse_target("203.0.113.5"), use_cache=False))
        by_key = {s.source: s for s in report.sources}
        assert by_key["virustotal"].status == "error"
        assert "HTTP 302" in by_key["virustotal"].note
        assert by_key["whois"].status == STATUS_OK
        assert all(r.url.host != "attacker.example" for r in seen)
        assert any(r.url.host == "rdap.arin.net" for r in seen)
    finally:
        engine.cache.close()
