"""Shared pytest fixtures."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from threatlens.core.consensus import WEIGHTS, compute_consensus
from threatlens.core.models import (
    CATEGORY_CONTEXT,
    CATEGORY_THREAT,
    STATUS_NOT_CONFIGURED,
    STATUS_OK,
    Report,
    SourceResult,
    Target,
)

ENV_KEYS = [
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "IPINFO_TOKEN",
    "OTX_API_KEY",
    "GREYNOISE_API_KEY",
    "THREATLENS_TIMEOUT",
    "THREATLENS_CONFIG_DIR",
    "THREATLENS_CACHE_DIR",
    "THREATLENS_DATA_DIR",
    "THREATLENS_ENV_FILE",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
]


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Keep every test away from the real home directory and API keys.

    Autouse so that no test can accidentally read real API keys or write cache
    or history files into the developer's home directory.
    """
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("THREATLENS_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("THREATLENS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("THREATLENS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def result_factory() -> Callable[..., SourceResult]:
    names = {
        "virustotal": "VirusTotal",
        "abuseipdb": "AbuseIPDB",
        "otx": "AlienVault OTX",
        "greynoise": "GreyNoise",
        "ipinfo": "IPinfo",
        "whois": "WHOIS / RDAP",
    }
    categories = {
        "virustotal": CATEGORY_THREAT,
        "abuseipdb": CATEGORY_THREAT,
        "otx": CATEGORY_THREAT,
        "greynoise": CATEGORY_THREAT,
        "ipinfo": CATEGORY_CONTEXT,
        "whois": CATEGORY_CONTEXT,
    }

    def make(
        source: str,
        status: str = STATUS_OK,
        score: float | None = None,
        summary: str = "",
        facts: list[dict[str, str]] | None = None,
        note: str = "",
        weight: float | None = None,
        **kwargs: Any,
    ) -> SourceResult:
        return SourceResult(
            source=source,
            name=names[source],
            category=categories[source],
            status=status,
            weight=WEIGHTS.get(source, 0.0) if weight is None else weight,
            score=score,
            summary=summary,
            facts=facts or [],
            note=note,
            **kwargs,
        )

    return make


def build_ip_results(factory: Callable[..., SourceResult]) -> list[SourceResult]:
    return [
        factory(
            "virustotal",
            score=87.5,
            summary="12/94 engines flagged it — 10 malicious, 4 suspicious.",
            facts=[
                {
                    "label": "Engine verdicts",
                    "value": "10 malicious · 4 suspicious · 70 harmless · 10 undetected",
                }
            ],
            link="https://www.virustotal.com/gui/ip-address/203.0.113.99",
            duration_ms=420,
        ),
        factory(
            "abuseipdb",
            score=100.0,
            summary="Confidence 100% from 42 reports by 17 reporters in 90 days.",
            facts=[{"label": "Reports (90d)", "value": "42 reports · 17 distinct reporters"}],
            link="https://www.abuseipdb.com/check/203.0.113.99",
            duration_ms=280,
        ),
        factory(
            "otx",
            score=73.6,
            summary="8 community pulses reference this indicator.",
            facts=[{"label": "Pulses", "value": "8"}],
            duration_ms=510,
        ),
        factory(
            "greynoise",
            score=100.0,
            summary="Classified malicious · internet scanner noise observed.",
            facts=[{"label": "Classification", "value": "Malicious"}],
            duration_ms=310,
        ),
        factory(
            "ipinfo",
            score=None,
            summary="Example Hosting Ltd · Frankfurt, Hesse, DE",
            facts=[
                {"label": "Organization", "value": "Example Hosting Ltd"},
                {"label": "Location", "value": "Frankfurt, Hesse, DE"},
                {"label": "Markup test", "value": "[bold red]literal brackets[/]"},
            ],
            duration_ms=190,
        ),
        factory(
            "whois",
            score=None,
            summary="Example Hosting Ltd · DE · EXAMPLE-NET",
            facts=[
                {"label": "Organization", "value": "Example Hosting Ltd"},
                {"label": "Abuse contact", "value": "abuse@example.net"},
                {"label": "Source", "value": "WHOIS port 43 · whois.ripe.net"},
            ],
            duration_ms=650,
        ),
    ]


@pytest.fixture
def sample_report(result_factory) -> Report:
    results = build_ip_results(result_factory)
    consensus = compute_consensus(results)
    return Report(
        target=Target(input="203.0.113.99", value="203.0.113.99", kind="ip", ip_version=4),
        generated_at="2026-12-29T18:30:00Z",
        elapsed_ms=740,
        consensus=consensus,
        sources=results,
        cache_enabled=True,
    )


def build_domain_results(
    factory: Callable[..., SourceResult],
    *,
    configured: bool = True,
) -> list[SourceResult]:
    vt = (
        factory(
            "virustotal",
            score=50.0,
            summary="4/94 engines flagged it — 3 malicious, 2 suspicious.",
        )
        if configured
        else factory(
            "virustotal",
            status=STATUS_NOT_CONFIGURED,
            note="Add VIRUSTOTAL_API_KEY to enable this feed.",
        )
    )
    return [
        vt,
        factory(
            "abuseipdb", status="not_applicable", note="AbuseIPDB only evaluates IP addresses."
        ),
        factory(
            "otx",
            score=39.3,
            summary="3 community pulses reference this indicator.",
            cached=True,
            cache_age_seconds=120,
        ),
        factory(
            "greynoise",
            status="not_applicable",
            note="GreyNoise Community only evaluates IP addresses.",
        ),
        factory(
            "ipinfo",
            status="not_applicable",
            note="IPinfo geolocation only evaluates IP addresses.",
        ),
        factory(
            "whois",
            score=None,
            summary="Example Registrar, Inc. · registered 1999-01-01",
            facts=[{"label": "Registrar", "value": "Example Registrar, Inc."}],
        ),
    ]


@pytest.fixture
def sample_domain_report(result_factory) -> Report:
    results = build_domain_results(result_factory)
    consensus = compute_consensus(results)
    return Report(
        target=Target(input="hxxps://Example[.]COM/login", value="example.com", kind="domain"),
        generated_at="2026-12-29T18:31:00Z",
        elapsed_ms=480,
        consensus=consensus,
        sources=results,
        cache_enabled=True,
    )
