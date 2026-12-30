"""Provider parsing, scoring normalisation, and error-mapping tests (mocked HTTP)."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Callable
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
from threatlens.providers import (
    AbuseIPDBProvider,
    GreyNoiseProvider,
    IPinfoProvider,
    OTXProvider,
    ProviderError,
    VirusTotalProvider,
    WhoisProvider,
    build_providers,
)
from threatlens.providers.base import request_json
from threatlens.providers.whois import port43 as whois_port43


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "virustotal_api_key": "vt-key",
        "abuseipdb_api_key": "abuse-key",
        "ipinfo_token": None,
        "otx_api_key": None,
        "greynoise_api_key": None,
        "timeout": 5.0,
        "cache_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


def call_provider(
    provider: Any,
    target: str,
    handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[Any, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    async def go() -> Any:
        transport = httpx.MockTransport(wrapped)
        async with httpx.AsyncClient(transport=transport) as client:
            return await provider.fetch(parse_target(target), client)

    return asyncio.run(go()), seen


def facts_dict(result: Any) -> dict[str, str]:
    return {fact["label"]: fact["value"] for fact in result.facts}


def boom(_: httpx.Request) -> httpx.Response:
    raise AssertionError("HTTP should not have been called")


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def test_build_providers_order_and_contract(isolated_env):
    settings = Settings.from_env()
    providers = build_providers(settings)
    assert [p.key for p in providers] == [
        "virustotal",
        "abuseipdb",
        "otx",
        "greynoise",
        "ipinfo",
        "whois",
    ]
    assert [p.weight for p in providers] == [0.4, 0.3, 0.15, 0.15, 0.0, 0.0]
    assert [p.category for p in providers] == [
        CATEGORY_THREAT,
        CATEGORY_THREAT,
        CATEGORY_THREAT,
        CATEGORY_THREAT,
        CATEGORY_CONTEXT,
        CATEGORY_CONTEXT,
    ]
    assert [p.ttl_seconds for p in providers] == [900, 21600, 3600, 3600, 86400, 86400]
    assert [p.order for p in providers] == sorted(p.order for p in providers)

    ip = parse_target("203.0.113.7")
    domain = parse_target("example.com")
    applicability = {p.key: (p.applicable(ip), p.applicable(domain)) for p in providers}
    assert applicability == {
        "virustotal": (True, True),
        "abuseipdb": (True, False),
        "otx": (True, True),
        "greynoise": (True, False),
        "ipinfo": (True, False),
        "whois": (True, True),
    }

    na = providers[1].not_applicable_result(domain)
    assert na.status == "not_applicable"
    assert na.source == "abuseipdb"
    assert na.score is None
    assert "IP addresses" in na.note

    err = providers[0].error_result("not_configured", "Add VIRUSTOTAL_API_KEY to enable this feed.")
    assert err.status == STATUS_NOT_CONFIGURED
    assert err.score is None
    assert err.category == CATEGORY_THREAT
    assert err.weight == 0.4


# ---------------------------------------------------------------------------
# request_json / base HTTP error translation
# ---------------------------------------------------------------------------


def test_request_json_timeout_and_network_errors():
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    def connect_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async def run(handler):
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await request_json(client, "https://api.example.test/thing")

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(timeout_handler))
    assert exc.value.status == "error"
    assert "api.example.test" in exc.value.message
    assert "timed out" in exc.value.message

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(connect_handler))
    assert exc.value.status == "error"
    assert "Network error" in exc.value.message
    assert "ConnectError" in exc.value.message


def test_request_json_success_and_nested_error_extraction():
    def ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"hello": "world"})

    async def run(handler):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await request_json(client, "https://api.example.test/thing")

    assert asyncio.run(run(ok)) == {"hello": "world"}

    def error_list(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={"errors": [{"detail": "bad indicator", "status": 400}]},
        )

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(error_list))
    assert exc.value.status == "error"
    assert exc.value.message == "HTTP 400: bad indicator"

    def html_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="<html>bad gateway</html>")

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(html_error))
    assert exc.value.message == "The service returned HTTP 502."

    def non_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not json</html>")

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(non_json))
    assert exc.value.status == "error"
    assert "non-JSON" in exc.value.message


def test_request_json_does_not_follow_redirects_by_default():
    seen: list[httpx.Request] = []

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "api.example.test":
            return httpx.Response(302, headers={"Location": "https://other.example.test/steal"})
        return httpx.Response(200, json={"leaked": True})

    async def run(follow: bool):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(redirect_handler),
            follow_redirects=False,
        ) as client:
            return await request_json(
                client,
                "https://api.example.test/check",
                headers={"x-apikey": "secret"},
                follow_redirects=follow,
            )

    with pytest.raises(ProviderError) as exc:
        asyncio.run(run(False))
    assert exc.value.status == "error"
    assert "HTTP 302" in exc.value.message
    assert [r.url.host for r in seen] == ["api.example.test"]

    seen.clear()
    assert asyncio.run(run(True)) == {"leaked": True}
    assert [r.url.host for r in seen] == ["api.example.test", "other.example.test"]


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------


def vt_payload(stats: dict[str, int], **attributes: Any) -> dict[str, Any]:
    return {
        "data": {
            "id": "203.0.113.99",
            "type": "ip_address",
            "attributes": {"last_analysis_stats": stats, **attributes},
        }
    }


def test_virustotal_ip_success(isolated_env):
    payload = vt_payload(
        {"malicious": 1, "suspicious": 2, "harmless": 70, "undetected": 3},
        total_votes={"malicious": 5, "harmless": 12},
        reputation=-7,
        tags=["malware", "c2", "malware"],
        categories={"Fortinet": "malware", "Xcitium": "malware"},
        as_owner="Example Hosting",
        asn=64500,
        network="203.0.113.0/24",
        last_analysis_date=1735689600,
    )
    result, seen = call_provider(
        VirusTotalProvider(make_settings()),
        "203.0.113.99",
        lambda request: httpx.Response(200, json=payload),
    )
    assert len(seen) == 1
    assert seen[0].method == "GET"
    assert str(seen[0].url) == "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.99"
    assert seen[0].headers["x-apikey"] == "vt-key"

    assert result.status == STATUS_OK
    assert result.source == "virustotal"
    assert result.category == CATEGORY_THREAT
    assert result.weight == 0.4
    # (1 + 0.5 * 2) / 8 * 100 = 25.0
    assert result.score == 25.0
    assert result.summary == "3/76 engines flagged it — 1 malicious, 2 suspicious."
    assert result.link == "https://www.virustotal.com/gui/ip-address/203.0.113.99"
    facts = facts_dict(result)
    assert facts["Engine verdicts"] == "1 malicious · 2 suspicious · 70 harmless · 3 undetected"
    assert facts["Community votes"] == "5 malicious · 12 harmless · reputation -7"
    assert facts["Tags"] == "malware, c2"
    assert facts["Categories"] == "malware"
    assert facts["Network"] == "203.0.113.0/24 · AS64500 · Example Hosting"
    assert facts["Last analyzed"] == "2025-01-01"


def test_virustotal_domain_clamps_at_100(isolated_env):
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 10,
                    "suspicious": 0,
                    "harmless": 60,
                    "undetected": 10,
                },
                "registrar": "Example Registrar, LLC",
            }
        }
    }
    result, seen = call_provider(
        VirusTotalProvider(make_settings()),
        "Example.COM",
        lambda request: httpx.Response(200, json=payload),
    )
    assert seen[0].url.path == "/api/v3/domains/example.com"
    assert result.score == 100.0
    assert result.summary == "10/80 engines flagged it — 10 malicious, 0 suspicious."
    assert result.link == "https://www.virustotal.com/gui/domain/example.com"
    facts = facts_dict(result)
    assert facts["Registrar"] == "Example Registrar, LLC"
    assert "Network" not in facts
    assert "Tags" not in facts
    assert "Last analyzed" not in facts


def test_virustotal_ipv6_endpoint(isolated_env):
    payload = vt_payload({"malicious": 0, "suspicious": 0, "harmless": 80, "undetected": 4})
    result, seen = call_provider(
        VirusTotalProvider(make_settings()),
        "2001:4860:4860::8888",
        lambda request: httpx.Response(200, json=payload),
    )
    assert "/api/v3/ip_addresses/" in seen[0].url.path
    assert "2001" in seen[0].url.path and "8888" in seen[0].url.path
    assert result.score == 0.0
    assert result.summary == "0/84 engines flagged it — 0 malicious, 0 suspicious."


def test_virustotal_missing_key_does_not_call_http(isolated_env):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            VirusTotalProvider(make_settings(virustotal_api_key=None)),
            "8.8.8.8",
            boom,
        )
    assert exc.value.status == "not_configured"
    assert "VIRUSTOTAL_API_KEY" in exc.value.message


@pytest.mark.parametrize(
    ("status", "body", "headers", "expected_status", "fragment"),
    [
        (404, {"error": {"code": "NotFoundError"}}, None, "not_found", "No VirusTotal report"),
        (429, {}, {"Retry-After": "30"}, "rate_limited", "Retry-After: 30"),
        (
            401,
            {"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}},
            None,
            "auth_error",
            "VIRUSTOTAL_API_KEY",
        ),
        (403, {}, None, "auth_error", "Access denied"),
        (500, {"error": {"message": "Backend unavailable"}}, None, "error", "Backend unavailable"),
        (502, {}, None, "error", "HTTP 502"),
    ],
)
def test_virustotal_http_errors(isolated_env, status, body, headers, expected_status, fragment):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            VirusTotalProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(status, json=body, headers=headers),
        )
    assert exc.value.status == expected_status
    assert fragment in exc.value.message


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"data": None},
        {"data": "not-a-dict"},
        {"data": []},
        {"data": {"attributes": {}}},
        {"data": {"attributes": {"last_analysis_stats": {}}}},
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0,
                    }
                }
            }
        },
    ],
)
def test_virustotal_unusable_payloads(isolated_env, payload):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            VirusTotalProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(200, json=payload),
        )
    assert exc.value.status == "error"


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


def test_abuseipdb_success(isolated_env):
    payload = {
        "data": {
            "ipAddress": "203.0.113.5",
            "isPublic": True,
            "ipVersion": 4,
            "isWhitelisted": False,
            "abuseConfidenceScore": 87,
            "countryCode": "DE",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example Hosting GmbH",
            "domain": "example.net",
            "hostnames": ["host1.example.net", "host2.example.net"],
            "isTor": True,
            "totalReports": 12,
            "numDistinctUsers": 5,
            "lastReportedAt": "2026-12-28T10:15:00+00:00",
        }
    }
    result, seen = call_provider(
        AbuseIPDBProvider(make_settings()),
        "203.0.113.5",
        lambda request: httpx.Response(200, json=payload),
    )
    assert len(seen) == 1
    assert seen[0].url.host == "api.abuseipdb.com"
    assert seen[0].url.path == "/api/v2/check"
    assert dict(seen[0].url.params) == {
        "ipAddress": "203.0.113.5",
        "maxAgeInDays": "90",
        "verbose": "true",
    }
    assert seen[0].headers["Key"] == "abuse-key"

    assert result.status == STATUS_OK
    assert result.source == "abuseipdb"
    assert result.weight == 0.3
    assert result.score == 87.0
    assert result.summary == "Confidence 87% from 12 reports by 5 reporters in 90 days."
    assert result.link == "https://www.abuseipdb.com/check/203.0.113.5"
    facts = facts_dict(result)
    assert facts["Reports (90d)"] == "12 reports · 5 distinct reporters"
    assert facts["Last reported"] == "2026-12-28"
    assert facts["Network"] == "Example Hosting GmbH · Data Center/Web Hosting/Transit · DE"
    assert facts["Hostnames"] == "host1.example.net, host2.example.net"
    assert facts["Flags"] == "Tor exit node"


def test_abuseipdb_zero_reports_and_whitelist(isolated_env):
    payload = {
        "data": {
            "abuseConfidenceScore": 0,
            "totalReports": 0,
            "numDistinctUsers": 0,
            "isWhitelisted": True,
            "hostnames": [],
            "lastReportedAt": None,
        }
    }
    result, _ = call_provider(
        AbuseIPDBProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert result.summary == "No abuse reports in the last 90 days (confidence 0%)."
    facts = facts_dict(result)
    assert facts["Reports (90d)"] == "0 reports · 0 distinct reporters"
    assert facts["Flags"] == "on AbuseIPDB whitelist"
    assert "Hostnames" not in facts
    assert "Last reported" not in facts


def test_abuseipdb_ipv6_encoding(isolated_env):
    payload = {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0}}
    result, seen = call_provider(
        AbuseIPDBProvider(make_settings()),
        "2001:4860:4860::8888",
        lambda request: httpx.Response(200, json=payload),
    )
    assert seen[0].url.params["ipAddress"] == "2001:4860:4860::8888"
    assert result.score == 0.0
    assert result.summary == "No abuse reports in the last 90 days (confidence 0%)."


def test_abuseipdb_missing_key(isolated_env):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            AbuseIPDBProvider(make_settings(abuseipdb_api_key=None)),
            "8.8.8.8",
            boom,
        )
    assert exc.value.status == "not_configured"
    assert "ABUSEIPDB_API_KEY" in exc.value.message


@pytest.mark.parametrize(
    ("status", "body", "headers", "expected_status", "fragment"),
    [
        (404, {}, None, "not_found", "No AbuseIPDB record"),
        (429, {"errors": [{"detail": "Rate limit exceeded"}]}, None, "rate_limited", "HTTP 429"),
        (401, {}, None, "auth_error", "ABUSEIPDB_API_KEY"),
        (
            422,
            {
                "errors": [
                    {"detail": "The ipAddress field must be a valid IP address.", "status": 422}
                ]
            },
            None,
            "error",
            "must be a valid IP address",
        ),
    ],
)
def test_abuseipdb_http_errors(isolated_env, status, body, headers, expected_status, fragment):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            AbuseIPDBProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(status, json=body, headers=headers),
        )
    assert exc.value.status == expected_status
    assert fragment in exc.value.message


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"data": {}},
        {"data": {"abuseConfidenceScore": "not-a-number"}},
        {"data": {"abuseConfidenceScore": "NaN"}},
        {"data": {"abuseConfidenceScore": "inf"}},
        {"data": {"abuseConfidenceScore": "-inf"}},
        {"data": {"abuseConfidenceScore": True}},
        {"data": {"abuseConfidenceScore": False}},
        {"data": {"abuseConfidenceScore": None}},
    ],
)
def test_abuseipdb_unusable_payloads(isolated_env, payload):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            AbuseIPDBProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(200, json=payload),
        )
    assert exc.value.status == "error"


# ---------------------------------------------------------------------------
# AlienVault OTX
# ---------------------------------------------------------------------------


def otx_payload(
    count: int,
    *,
    pulses: list[dict[str, Any]] | None = None,
    validation: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    if pulses is None:
        pulses = [{"name": f"Pulse {index}"} for index in range(min(count, 3))]
    return {
        "pulse_info": {"count": count, "pulses": pulses},
        "validation": validation or [],
        "false_positive": [],
        **extra,
    }


def test_otx_keyless_domain_success(isolated_env):
    payload = otx_payload(
        6,
        pulses=[
            {"name": "Pulse A"},
            {"name": "Pulse A"},
            {"name": "Pulse B"},
            {"name": "Pulse C"},
            {"name": "Pulse D"},
            {"name": "Pulse E"},
        ],
        reputation=12,
    )
    result, seen = call_provider(
        OTXProvider(make_settings()),
        "example.com",
        lambda request: httpx.Response(200, json=payload),
    )
    assert len(seen) == 1
    assert (
        str(seen[0].url)
        == "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general"
    )
    assert "x-otx-api-key" not in seen[0].headers

    assert result.status == STATUS_OK
    assert result.source == "otx"
    assert result.weight == 0.15
    assert result.score == round(100.0 * (1.0 - math.exp(-6 / 6.0)), 1) == 63.2
    assert result.summary == "6 community pulses reference this indicator."
    assert result.link == "https://otx.alienvault.com/indicator/domain/example.com"
    facts = facts_dict(result)
    assert facts["Pulses"] == "6"
    assert facts["Top pulses"] == "Pulse A; Pulse B; Pulse C (+2 more)"
    assert facts["Reputation"] == "12"
    assert "Validation" not in facts


def test_otx_whitelist_overrides_pulse_count(isolated_env):
    payload = otx_payload(
        50,
        validation=[
            {
                "source": "akamai",
                "name": "Akamai Popular Domain",
                "message": "Akamai rank: #1608",
            },
            {
                "source": "whitelist",
                "name": "Whitelisted domain",
                "message": "Whitelisted domain example.com",
            },
        ],
    )
    result, _seen = call_provider(
        OTXProvider(make_settings()),
        "example.com",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert result.summary == (
        "50 pulses, but OTX validation flags it as whitelisted or a known false positive."
    )
    facts = facts_dict(result)
    assert facts["Pulses"] == "50"
    assert facts["Validation"] == "Akamai Popular Domain; Whitelisted domain"
    assert "Top pulses" not in facts


def test_otx_false_positive_validation_overrides(isolated_env):
    payload = otx_payload(
        3,
        pulses=[{"name": "Suspicious infra"}],
        validation=[
            {
                "source": "false_positive",
                "name": "Known False Positive",
                "message": "Known False Positive",
            }
        ],
    )
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert result.summary == (
        "3 pulses, but OTX validation flags it as whitelisted or a known false positive."
    )
    assert facts_dict(result)["Validation"] == "Known False Positive"


def test_otx_accepted_false_positive_report_overrides(isolated_env):
    payload = otx_payload(
        2,
        pulses=[{"name": "Old pulse"}],
        false_positive=[{"assessment": "accepted", "report_date": "2021-03-16"}],
    )
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert "known false positive" in result.summary
    assert "Top pulses" not in facts_dict(result)


def test_otx_rejected_false_positive_report_does_not_override(isolated_env):
    payload = otx_payload(
        1,
        pulses=[{"name": "Active pulse"}],
        false_positive=[{"assessment": "rejected", "report_date": "2021-03-16"}],
    )
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    expected = round(100.0 * (1.0 - math.exp(-1 / 6.0)), 1)
    assert result.score == expected
    assert result.summary == "1 community pulse references this indicator."
    assert facts_dict(result)["Top pulses"] == "Active pulse"


@pytest.mark.parametrize(
    "message",
    [
        "Not a false positive",
        "Not whitelisted",
        "Removed from whitelist",
        "No longer on the whitelist",
        "False positive report rejected",
        "Whitelisted: no",
    ],
)
def test_otx_negated_validation_text_does_not_override(isolated_env, message):
    payload = otx_payload(
        2,
        pulses=[{"name": "Active pulse"}],
        validation=[{"source": "community", "name": "Analyst note", "message": message}],
    )
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "203.0.113.5",
        lambda request: httpx.Response(200, json=payload),
    )
    expected = round(100.0 * (1.0 - math.exp(-2 / 6.0)), 1)
    assert result.score == expected
    assert facts_dict(result)["Top pulses"] == "Active pulse"


def test_otx_positive_free_text_validation_still_overrides(isolated_env):
    payload = otx_payload(
        2,
        pulses=[{"name": "Noisy pulse"}],
        validation=[
            {
                "source": "community",
                "name": "Analyst note",
                "message": "Known false positive — shared CDN",
            }
        ],
    )
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "203.0.113.5",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0


def test_otx_zero_pulses_is_a_clean_vote(isolated_env):
    payload = otx_payload(0)
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "203.0.113.9",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert result.status == STATUS_OK
    assert result.summary == "No OTX pulses reference this indicator."
    facts = facts_dict(result)
    assert facts["Pulses"] == "0"
    assert "Top pulses" not in facts
    assert result.link == "https://otx.alienvault.com/indicator/ip/203.0.113.9"


def test_otx_api_key_ipv6_and_missing_count(isolated_env):
    payload = {
        "pulse_info": {"pulses": [{"name": "IPv6 pulse"}]},
        "validation": [],
    }
    result, seen = call_provider(
        OTXProvider(make_settings(otx_api_key="otx-key")),
        "2001:4860:4860::8888",
        lambda request: httpx.Response(200, json=payload),
    )
    assert seen[0].headers["X-OTX-API-KEY"] == "otx-key"
    assert "/IPv6/" in seen[0].url.path
    assert seen[0].url.path.endswith("/general")
    assert result.score == round(100.0 * (1.0 - math.exp(-1 / 6.0)), 1)
    assert facts_dict(result)["Pulses"] == "1"


def test_otx_handles_missing_pulse_info(isolated_env):
    result, _ = call_provider(
        OTXProvider(make_settings()),
        "example.com",
        lambda request: httpx.Response(200, json={}),
    )
    assert result.score == 0.0
    assert result.summary == "No OTX pulses reference this indicator."


@pytest.mark.parametrize(
    ("status", "body", "expected_status", "fragment"),
    [
        (404, {"detail": "not found"}, "not_found", "No AlienVault OTX record"),
        (429, {}, "rate_limited", "HTTP 429"),
        (401, {}, "auth_error", "OTX_API_KEY"),
        (500, {"detail": "server exploded"}, "error", "server exploded"),
    ],
)
def test_otx_http_errors(isolated_env, status, body, expected_status, fragment):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            OTXProvider(make_settings()),
            "example.com",
            lambda request: httpx.Response(status, json=body),
        )
    assert exc.value.status == expected_status
    assert fragment in exc.value.message


def test_otx_non_object_response(isolated_env):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            OTXProvider(make_settings()),
            "example.com",
            lambda request: httpx.Response(200, json=[]),
        )
    assert exc.value.status == "error"


# ---------------------------------------------------------------------------
# GreyNoise
# ---------------------------------------------------------------------------


def test_greynoise_malicious(isolated_env):
    payload = {
        "ip": "185.220.101.1",
        "noise": True,
        "riot": False,
        "classification": "malicious",
        "name": "Tor exit relay",
        "link": "https://viz.greynoise.io/ip/185.220.101.1",
        "last_seen": "2026-12-28",
        "message": "Success",
    }
    result, seen = call_provider(
        GreyNoiseProvider(make_settings()),
        "185.220.101.1",
        lambda request: httpx.Response(200, json=payload),
    )
    assert str(seen[0].url) == "https://api.greynoise.io/v3/community/185.220.101.1"
    assert "key" not in seen[0].headers
    assert result.status == STATUS_OK
    assert result.source == "greynoise"
    assert result.weight == 0.15
    assert result.score == 100.0
    assert result.summary == "Classified malicious · internet scanner noise observed."
    assert result.link == "https://viz.greynoise.io/ip/185.220.101.1"
    facts = facts_dict(result)
    assert facts["Classification"] == "Malicious"
    assert facts["Scanner noise"] == "Yes"
    assert facts["RIOT"] == "No"
    assert facts["Actor"] == "Tor exit relay"
    assert facts["Last seen"] == "2026-12-28"


def test_greynoise_benign_riot_with_key(isolated_env):
    payload = {
        "ip": "8.8.8.8",
        "noise": False,
        "riot": True,
        "classification": "benign",
        "name": "Google Public DNS",
        "last_seen": "2026-12-20T00:00:00Z",
    }
    result, seen = call_provider(
        GreyNoiseProvider(make_settings(greynoise_api_key="gn-key")),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert seen[0].headers["key"] == "gn-key"
    assert result.score == 0.0
    assert result.summary == "Classified benign · known business service (RIOT)."
    facts = facts_dict(result)
    assert facts["Classification"] == "Benign"
    assert facts["Scanner noise"] == "No"
    assert facts["RIOT"] == "Known benign business"
    assert facts["Last seen"] == "2026-12-20"


def test_greynoise_benign_plain_and_missing_actor(isolated_env):
    payload = {
        "ip": "8.8.8.8",
        "noise": False,
        "riot": False,
        "classification": "benign",
        "name": "unknown",
    }
    result, _ = call_provider(
        GreyNoiseProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.score == 0.0
    assert result.summary == "Classified benign by GreyNoise Community."
    facts = facts_dict(result)
    assert "Actor" not in facts
    assert "Last seen" not in facts


@pytest.mark.parametrize(
    ("status", "body", "expected_status", "fragment"),
    [
        (404, {"message": "IP not observed"}, "not_found", "Not observed by GreyNoise Community"),
        (200, {"ip": "8.8.8.8", "classification": "unknown"}, "not_found", "no malicious/benign"),
        (429, {"message": "rate limit"}, "rate_limited", "HTTP 429"),
        (401, {"message": "invalid key"}, "auth_error", "GREYNOISE_API_KEY"),
        (200, [], "error", "unexpected response shape"),
    ],
)
def test_greynoise_errors_and_unclassified(isolated_env, status, body, expected_status, fragment):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            GreyNoiseProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(status, json=body),
        )
    assert exc.value.status == expected_status
    assert fragment in exc.value.message


# ---------------------------------------------------------------------------
# IPinfo
# ---------------------------------------------------------------------------


def test_ipinfo_keyless_success(isolated_env):
    payload = {
        "ip": "8.8.8.8",
        "hostname": "dns.google",
        "city": "Mountain View",
        "region": "California",
        "country": "US",
        "loc": "37.4056,-122.0775",
        "org": "AS15169 Google LLC",
        "postal": "94043",
        "timezone": "America/Los_Angeles",
    }
    result, seen = call_provider(
        IPinfoProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(200, json=payload),
    )
    assert str(seen[0].url) == "https://ipinfo.io/8.8.8.8/json"
    assert "authorization" not in seen[0].headers
    assert result.status == STATUS_OK
    assert result.source == "ipinfo"
    assert result.category == CATEGORY_CONTEXT
    assert result.weight == 0.0
    assert result.score is None
    assert result.summary == "Google LLC · Mountain View, California, US"
    facts = facts_dict(result)
    assert facts["Organization"] == "Google LLC"
    assert facts["ASN"] == "AS15169"
    assert facts["Location"] == "Mountain View, California, US"
    assert facts["Hostname"] == "dns.google"
    assert facts["Coordinates"] == "37.4056,-122.0775"
    assert facts["Timezone"] == "America/Los_Angeles"
    assert facts["Access"] == "Keyless (rate-limited)"
    assert result.has_vote is False


def test_ipinfo_token_and_org_without_asn(isolated_env):
    payload = {"ip": "203.0.113.5", "country": "DE", "org": "Example Org"}
    result, seen = call_provider(
        IPinfoProvider(make_settings(ipinfo_token="ipinfo-secret")),
        "203.0.113.5",
        lambda request: httpx.Response(200, json=payload),
    )
    assert seen[0].headers["authorization"] == "Bearer ipinfo-secret"
    assert result.summary == "Example Org · DE"
    facts = facts_dict(result)
    assert facts["Organization"] == "Example Org"
    assert "ASN" not in facts
    assert facts["Location"] == "DE"
    assert facts["Access"] == "Authenticated with IPINFO_TOKEN"


def test_ipinfo_bogon(isolated_env):
    result, _ = call_provider(
        IPinfoProvider(make_settings()),
        "192.168.1.1",
        lambda request: httpx.Response(200, json={"ip": "192.168.1.1", "bogon": True}),
    )
    assert result.status == STATUS_OK
    assert result.summary == "Non-public / bogon address — no public geolocation."
    assert facts_dict(result) == {"Bogon": "Yes", "IP": "192.168.1.1"}
    assert result.link == "https://ipinfo.io/192.168.1.1"


def test_ipinfo_empty_payload_falls_back_to_target(isolated_env):
    with_payload = {"ip": "203.0.113.5"}
    result, _ = call_provider(
        IPinfoProvider(make_settings()),
        "203.0.113.5",
        lambda request: httpx.Response(200, json=with_payload),
    )
    assert result.summary == "203.0.113.5"
    assert facts_dict(result) == {"Access": "Keyless (rate-limited)"}


@pytest.mark.parametrize(
    ("status", "body", "expected_status", "fragment"),
    [
        (404, {}, "not_found", "IPinfo has no record"),
        (429, {}, "rate_limited", "HTTP 429"),
        (401, {}, "auth_error", "IPINFO_TOKEN"),
        (500, {"error": {"title": "Upstream failure"}}, "error", "Upstream failure"),
        (200, [], "error", "unexpected response shape"),
    ],
)
def test_ipinfo_errors(isolated_env, status, body, expected_status, fragment):
    with pytest.raises(ProviderError) as exc:
        call_provider(
            IPinfoProvider(make_settings()),
            "8.8.8.8",
            lambda request: httpx.Response(status, json=body),
        )
    assert exc.value.status == expected_status
    assert fragment in exc.value.message


# ---------------------------------------------------------------------------
# WHOIS / RDAP
# ---------------------------------------------------------------------------

IANA_REFERRAL = "domain: GITHUB.COM\r\nrefer:        whois.verisign-grs.com\r\n"

VERISIGN_REGISTRY = """\
   Domain Name: GITHUB.COM
   Registry Domain ID: 1264985_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.markmonitor.com
   Registrar: MarkMonitor Inc.
   Registrar Abuse Contact Email: abusecomplaints@markmonitor.com
   Registrar Abuse Contact Phone: +1.2086851750
   Updated Date: 2026-09-07T09:00:00Z
   Creation Date: 2007-10-09T18:20:50Z
   Registry Expiry Date: 2028-10-09T18:20:50Z
   Name Server: DNS1.P08.NSONE.NET
   Name Server: DNS2.P08.NSONE.NET
   Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
"""

MARKMONITOR_REGISTRAR = """\
Domain Name: github.com
Registrar WHOIS Server: whois.markmonitor.com
Registrar: MarkMonitor Inc.
Registrar Abuse Contact Email: abusecomplaints@markmonitor.com
Creation Date: 2007-10-09T00:00:00Z
Registrar Registration Expiration Date: 2028-10-09T00:00:00Z
Updated Date: 2026-09-07T00:00:00Z
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Registrant Organization: GitHub, Inc.
Registrant Country: US
Name Server: DNS1.P08.NSONE.NET.
Name Server: DNS2.P08.NSONE.NET.
DNSSEC: unsigned
"""

ARIN_IP = """\
NetRange:       8.8.8.0 - 8.8.8.255
CIDR:           8.8.8.0/24
NetName:        GOGL
NetHandle:      NET-8-8-8-0-2
OrgName:        Google LLC
Country:        US
OriginAS:       AS15169
RegDate:        2023-12-28
Updated:        2023-12-28
OrgAbuseEmail:  network-abuse@google.com
"""

RIPE_IP = """\
inetnum:        193.0.0.0 - 193.0.7.255
netname:        RIPE-NCC
descr:          RIPE Network Coordination Centre
country:        NL
org-name:       RIPE NCC
created:        2003-03-17T12:15:57Z
last-modified:  2024-01-01T00:00:00Z
abuse-mailbox:  abuse@ripe.net
"""

RDAP_DOMAIN = {
    "objectClassName": "domain",
    "ldhName": "example.com",
    "status": ["client delete prohibited", "client transfer prohibited"],
    "entities": [
        {
            "objectClassName": "entity",
            "handle": "376",
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"],
                ],
            ],
            "entities": [
                {
                    "objectClassName": "entity",
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["fn", {}, "text", ""],
                            ["email", {}, "text", "abuse@iana.org"],
                        ],
                    ],
                }
            ],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:36Z"},
    ],
    "nameservers": [
        {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
        {"objectClassName": "nameserver", "ldhName": "B.IANA-SERVERS.NET"},
    ],
}

RDAP_IP = {
    "objectClassName": "ip network",
    "handle": "NET-8-8-8-0-2",
    "name": "GOGL",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "country": "US",
    "events": [
        {"eventAction": "registration", "eventDate": "2023-12-28T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2023-12-28T00:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [["email", {}, "text", "network-abuse@google.com"]],
                    ],
                }
            ],
        }
    ],
}


def fake_whois(monkeypatch, responses: dict[str, Any]) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []

    def query(server: str, search: str, timeout: float) -> str:
        calls.append((server, search))
        value = responses.get(server)
        if isinstance(value, Exception):
            raise value
        if value is None:
            raise ProviderError("error", f"WHOIS query to {server} failed (connection refused).")
        return value

    monkeypatch.setattr(whois_port43, "query_whois", query)
    return calls


def test_whois_domain_registrar_chain(monkeypatch, isolated_env):
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": VERISIGN_REGISTRY,
            "whois.markmonitor.com": MARKMONITOR_REGISTRAR,
        },
    )
    provider = WhoisProvider(make_settings())
    summary, facts = provider._whois_lookup(parse_target("GitHub.com"))
    assert [server for server, _ in calls] == [
        "whois.iana.org",
        "whois.verisign-grs.com",
        "whois.markmonitor.com",
    ]
    assert all(query == "github.com" for _, query in calls)
    assert summary == "MarkMonitor Inc. · registered 2007-10-09"
    fact_map = dict(facts)
    assert fact_map["Registrar"] == "MarkMonitor Inc."
    assert fact_map["Registered"] == "2007-10-09"
    assert fact_map["Expires"] == "2028-10-09"
    assert fact_map["Updated"] == "2026-09-07"
    assert fact_map["Nameservers"] == "dns1.p08.nsone.net, dns2.p08.nsone.net"
    assert fact_map["Status"] == "client delete prohibited, client transfer prohibited"
    assert fact_map["Registrant"] == "GitHub, Inc. (US)"
    assert fact_map["Abuse contact"] == "abusecomplaints@markmonitor.com"
    assert fact_map["DNSSEC"] == "unsigned"
    assert fact_map["Source"] == "WHOIS port 43 · whois.markmonitor.com → whois.verisign-grs.com"


def test_whois_domain_skips_iana_as_registrar_and_falls_back_to_registry(monkeypatch, isolated_env):
    registry = """\
   Domain Name: EXAMPLE.COM
   Registrar WHOIS Server: whois.iana.org
   Registrar: Example Registrar
   Creation Date: 1995-08-14T04:00:00Z
   Name Server: A.IANA-SERVERS.NET
   Name Server: B.IANA-SERVERS.NET
   Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Registrant Organization: Example Org
   Registrant Country: US
   Registrant Email: registrant@example.com
"""
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": registry,
        },
    )
    summary, facts = WhoisProvider(make_settings())._whois_lookup(parse_target("example.com"))
    assert [server for server, _ in calls] == ["whois.iana.org", "whois.verisign-grs.com"]
    assert summary == "Example Registrar · registered 1995-08-14"
    fact_map = dict(facts)
    assert fact_map["Registrant"] == "Example Org (US)"
    assert fact_map["Registrar"] == "Example Registrar"
    assert "Abuse contact" not in fact_map
    assert fact_map["Source"] == "WHOIS port 43 · whois.verisign-grs.com"


def test_whois_domain_ignores_failed_registrar_query(monkeypatch, isolated_env):
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": VERISIGN_REGISTRY,
            "whois.markmonitor.com": ProviderError("error", "connection reset"),
        },
    )
    summary, facts = WhoisProvider(make_settings())._whois_lookup(parse_target("github.com"))
    assert [server for server, _ in calls] == [
        "whois.iana.org",
        "whois.verisign-grs.com",
        "whois.markmonitor.com",
    ]
    assert summary == "MarkMonitor Inc. · registered 2007-10-09"
    fact_map = dict(facts)
    assert fact_map["Nameservers"] == "dns1.p08.nsone.net, dns2.p08.nsone.net"
    assert fact_map["Status"] == "client delete prohibited, client transfer prohibited"
    assert fact_map["Source"] == "WHOIS port 43 · whois.verisign-grs.com"


def test_whois_skips_registrar_whois_server_when_same_as_registry(monkeypatch, isolated_env):
    registry = VERISIGN_REGISTRY.replace("whois.markmonitor.com", "whois.verisign-grs.com")
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": registry,
        },
    )
    WhoisProvider(make_settings())._whois_lookup(parse_target("github.com"))
    assert [server for server, _ in calls] == ["whois.iana.org", "whois.verisign-grs.com"]


def test_whois_ip_arin_normalisation(monkeypatch, isolated_env):
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": "inetnum: 8.8.8.0 - 8.8.8.255\nrefer: whois.arin.net\n",
            "whois.arin.net": ARIN_IP,
        },
    )
    summary, facts = WhoisProvider(make_settings())._whois_lookup(parse_target("8.8.8.8"))
    assert [server for server, _ in calls] == ["whois.iana.org", "whois.arin.net"]
    assert summary == "Google LLC · US · GOGL"
    fact_map = dict(facts)
    assert fact_map["Network"] == "GOGL (NET-8-8-8-0-2) · 8.8.8.0 - 8.8.8.255"
    assert fact_map["Organization"] == "Google LLC"
    assert fact_map["Country"] == "US"
    assert fact_map["Origin AS"] == "AS15169"
    assert fact_map["Registered"] == "2023-12-28"
    assert fact_map["Updated"] == "2023-12-28"
    assert fact_map["Abuse contact"] == "network-abuse@google.com"
    assert fact_map["Source"] == "WHOIS port 43 · whois.arin.net"


def test_whois_ip_ripe_normalisation(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {
            "whois.iana.org": "refer: whois.ripe.net\n",
            "whois.ripe.net": RIPE_IP,
        },
    )
    summary, facts = WhoisProvider(make_settings())._whois_lookup(parse_target("193.0.0.1"))
    assert summary == "RIPE NCC · NL · RIPE-NCC"
    fact_map = dict(facts)
    assert fact_map["Network"] == "RIPE-NCC · 193.0.0.0 - 193.0.7.255"
    assert fact_map["Organization"] == "RIPE NCC"
    assert fact_map["Country"] == "NL"
    assert fact_map["Registered"] == "2003-03-17"
    assert fact_map["Updated"] == "2024-01-01"
    assert fact_map["Abuse contact"] == "abuse@ripe.net"
    assert fact_map["Source"] == "WHOIS port 43 · whois.ripe.net"


def test_whois_without_iana_referral_raises(monkeypatch, isolated_env):
    fake_whois(monkeypatch, {"whois.iana.org": "domain: EXAMPLE.COM\n"})
    with pytest.raises(ProviderError) as exc:
        WhoisProvider(make_settings())._whois_lookup(parse_target("example.com"))
    assert exc.value.status == "error"
    assert "referral" in exc.value.message


def test_whois_invalid_referral_host_raises(monkeypatch, isolated_env):
    fake_whois(monkeypatch, {"whois.iana.org": "refer: whois.iana.org\n"})
    with pytest.raises(ProviderError) as exc:
        WhoisProvider(make_settings())._whois_lookup(parse_target("example.com"))
    assert exc.value.status == "error"
    assert "invalid referral" in exc.value.message


def test_whois_no_match_is_not_found(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": 'No match for "NOPE-EXAMPLE.COM".\r\n',
        },
    )
    with pytest.raises(ProviderError) as exc:
        WhoisProvider(make_settings())._whois_lookup(parse_target("nope-example.com"))
    assert exc.value.status == "not_found"


def test_whois_rdap_fallback_follows_redirects(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query to whois.iana.org timed out.")},
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "rdap.org":
            return httpx.Response(
                302,
                headers={"Location": "https://rdap.verisign.com/com/v1/domain/example.com"},
            )
        return httpx.Response(200, json=RDAP_DOMAIN)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        ) as client:
            return await WhoisProvider(make_settings()).fetch(parse_target("example.com"), client)

    result = asyncio.run(run())
    assert [r.url.host for r in seen] == ["rdap.org", "rdap.verisign.com"]
    assert result.status == STATUS_OK


def test_whois_rdap_fallback_domain(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query to whois.iana.org timed out.")},
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://rdap.org/domain/example.com"
        return httpx.Response(200, json=RDAP_DOMAIN)

    result, seen = call_provider(WhoisProvider(make_settings()), "example.com", handler)
    assert len(seen) == 1
    assert result.status == STATUS_OK
    assert result.category == CATEGORY_CONTEXT
    assert result.score is None
    assert result.summary.startswith(
        "RESERVED-Internet Assigned Numbers Authority · registered 1995-08-14"
    )
    fact_map = facts_dict(result)
    assert fact_map["Registrar"] == "RESERVED-Internet Assigned Numbers Authority"
    assert fact_map["Registered"] == "1995-08-14"
    assert fact_map["Expires"] == "2027-08-13"
    assert fact_map["Updated"] == "2026-08-14"
    assert fact_map["Nameservers"] == "a.iana-servers.net, b.iana-servers.net"
    assert fact_map["Status"] == "client delete prohibited, client transfer prohibited"
    assert fact_map["Abuse contact"] == "abuse@iana.org"
    assert fact_map["Source"] == "RDAP fallback · rdap.org"


def test_whois_rdap_fallback_ip(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": "domain: 8.8.8.8\n"},  # no referral
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://rdap.org/ip/8.8.8.8"
        return httpx.Response(200, json=RDAP_IP)

    result, _ = call_provider(WhoisProvider(make_settings()), "8.8.8.8", handler)
    assert result.status == STATUS_OK
    assert result.summary == "Google LLC · US · GOGL"
    fact_map = facts_dict(result)
    assert fact_map["Network"] == "GOGL · 8.8.8.0 – 8.8.8.255"
    assert fact_map["Organization"] == "Google LLC"
    assert fact_map["Country"] == "US"
    assert fact_map["Abuse contact"] == "network-abuse@google.com"
    assert fact_map["Registered"] == "2023-12-28"
    assert fact_map["Source"] == "RDAP fallback · rdap.org"


def test_whois_success_does_not_call_rdap(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {
            "whois.iana.org": "refer: whois.arin.net\n",
            "whois.arin.net": ARIN_IP,
        },
    )
    result, seen = call_provider(WhoisProvider(make_settings()), "8.8.8.8", boom)
    assert seen == []
    assert result.status == STATUS_OK
    assert facts_dict(result)["Source"].startswith("WHOIS port 43")


def test_whois_and_rdap_both_not_found(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {
            "whois.iana.org": IANA_REFERRAL,
            "whois.verisign-grs.com": 'No match for "MISSING-EXAMPLE.COM".\r\n',
        },
    )
    with pytest.raises(ProviderError) as exc:
        call_provider(
            WhoisProvider(make_settings()),
            "missing-example.com",
            lambda request: httpx.Response(404, json={"errorCode": 404}),
        )
    assert exc.value.status == "not_found"
    assert exc.value.message == "No WHOIS or RDAP registration record found for this target."


def test_whois_rdap_not_found_but_whois_errored_is_not_found(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query to whois.iana.org timed out.")},
    )
    with pytest.raises(ProviderError) as exc:
        call_provider(
            WhoisProvider(make_settings()),
            "example.com",
            lambda request: httpx.Response(404, json={"errorCode": 404}),
        )
    assert exc.value.status == "not_found"
    assert "WHOIS also failed" in exc.value.message


def test_whois_success_short_circuits_rdap_errors(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {
            "whois.iana.org": "refer: whois.arin.net\n",
            "whois.arin.net": ARIN_IP,
        },
    )
    result, _ = call_provider(
        WhoisProvider(make_settings()),
        "8.8.8.8",
        lambda request: httpx.Response(500, json={"error": "RDAP down"}),
    )
    assert result.status == STATUS_OK


def test_whois_rdap_and_whois_both_error(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query to whois.iana.org timed out.")},
    )
    with pytest.raises(ProviderError) as exc:
        call_provider(
            WhoisProvider(make_settings()),
            "example.com",
            lambda request: httpx.Response(500, json={"error": "RDAP exploded"}),
        )
    assert exc.value.status == "error"
    assert "WHOIS failed" in exc.value.message
    assert "RDAP fallback failed" in exc.value.message


def test_whois_rdap_unusable_payloads(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query failed (connection refused).")},
    )
    for payload in ([], {"objectClassName": "domain"}, {"events": []}):
        with pytest.raises(ProviderError) as exc:
            call_provider(
                WhoisProvider(make_settings()),
                "example.com",
                lambda request, payload=payload: httpx.Response(200, json=payload),
            )
        assert exc.value.status in {"error", "not_found"}


def test_whois_rdap_ip_cidr_only_payload(monkeypatch, isolated_env):
    fake_whois(
        monkeypatch,
        {"whois.iana.org": ProviderError("error", "WHOIS query failed (connection refused).")},
    )
    payload = {
        "handle": "NET-203-0-113-0-1",
        "cidr0_cidrs": [{"v4prefix": "203.0.113.0", "length": 24}],
        "events": [{"eventAction": "last changed", "eventDate": "2025-02-03T00:00:00Z"}],
    }
    result, _ = call_provider(
        WhoisProvider(make_settings()),
        "203.0.113.7",
        lambda request: httpx.Response(200, json=payload),
    )
    assert result.summary == "NET-203-0-113-0-1"
    fact_map = facts_dict(result)
    assert fact_map["Network"] == "NET-203-0-113-0-1 · 203.0.113.0/24"
    assert fact_map["Updated"] == "2025-02-03"
    assert fact_map["Source"] == "RDAP fallback · rdap.org"


def test_whois_private_ipv6_query(monkeypatch, isolated_env):
    calls = fake_whois(
        monkeypatch,
        {
            "whois.iana.org": "refer: whois.arin.net\n",
            "whois.arin.net": ARIN_IP,
        },
    )
    WhoisProvider(make_settings())._whois_lookup(parse_target("2001:4860:4860::8888"))
    assert calls[0][1] == "2001:4860:4860::8888"
