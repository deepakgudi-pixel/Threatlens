"""Rich UI rendering tests (plain text output captured through a pipe console)."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from threatlens import ui
from threatlens.config import Settings
from threatlens.core.models import (
    CATEGORY_THREAT,
    STATUS_ERROR,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_RATE_LIMITED,
    Target,
)
from threatlens.core.targeting import parse_target
from threatlens.providers import build_providers


def make_console(*, terminal: bool = False, width: int = 220) -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        width=width,
        force_terminal=terminal,
        color_system="truecolor" if terminal else None,
        highlight=False,
        emoji=False,
        legacy_windows=False,
    )
    return console, buffer


def render_ip(report, **kwargs):
    console, buffer = make_console(**kwargs)
    ui.render_report(console, report)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Small formatting helpers
# ---------------------------------------------------------------------------


def test_make_bar_and_signal_color_boundaries():
    assert ui._make_bar(None, 10) == "░" * 10
    assert ui._make_bar(0, 10) == "░" * 10
    assert ui._make_bar(100, 10) == "█" * 10
    assert ui._make_bar(50, 10) == "█████░░░░░"
    assert ui._make_bar(1000, 4) == "████"
    assert ui._make_bar(-50, 4) == "░░░░"
    # Any non-zero weight fills at least one cell.
    assert ui._make_bar(1, 20) == "█" + "░" * 19

    assert ui._signal_color(None) == ui.C_MUTED
    assert ui._signal_color(0) == ui.C_GREEN
    assert ui._signal_color(11.9) == ui.C_GREEN
    assert ui._signal_color(12) == ui.C_YELLOW
    assert ui._signal_color(34.9) == ui.C_YELLOW
    assert ui._signal_color(35) == ui.C_ORANGE
    assert ui._signal_color(69.9) == ui.C_ORANGE
    assert ui._signal_color(70) == ui.C_RED
    assert ui._signal_color(100) == ui.C_RED


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (86400, "1d"),
        (172800, "2d"),
        (3600, "1h"),
        (900, "15m"),
        (60, "1m"),
        (45, "45s"),
        (0, "0s"),
    ],
)
def test_format_ttl(seconds, expected):
    assert ui._format_ttl(seconds) == expected


def test_format_seconds_and_timestamp():
    assert ui._format_seconds(None) == ""
    assert ui._format_seconds(0) == "0ms"
    assert ui._format_seconds(999) == "999ms"
    assert ui._format_seconds(1000) == "1.0s"
    assert ui._format_seconds(12345) == "12.3s"

    assert ui._format_timestamp("2026-12-29T18:30:00Z") == "2026-12-29 18:30 UTC"
    assert ui._format_timestamp("2026-12-29T18:30:00Z", "%Y-%m-%d %H:%M") == "2026-12-29 18:30"
    assert ui._format_timestamp("not a timestamp") == "not a timestamp"
    assert ui._format_timestamp("") == ""


def test_target_label_and_ip_versions():
    assert Target("x", "8.8.8.8", "ip", 4).label == "IPv4 address"
    assert Target("x", "2001:4860:4860::8888", "ip", 6).label == "IPv6 address"
    assert Target("x", "example.com", "domain").label == "Domain"


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------


def test_render_report_ip_full(sample_report):
    output = render_ip(sample_report)
    assert "203.0.113.99" in output
    assert "IPv4 address" in output
    assert "HIGH RISK" in output
    assert "91" in output
    assert "Strong malicious consensus" in output
    assert "Confidence" in output and "HIGH" in output
    assert "Feed coverage" in output and "100%" in output
    assert "Votes" in output and "4/4" in output

    # Every source and its evidence is present.
    for name in (
        "VirusTotal",
        "AbuseIPDB",
        "AlienVault OTX",
        "GreyNoise",
        "IPinfo",
        "WHOIS / RDAP",
    ):
        assert name in output
    assert "88 /100" in output  # 87.5 rounds half-even via round(87.5) -> 88? see below
    assert "12/94 engines flagged it" in output
    assert "Confidence 100% from 42 reports" in output

    # Section titles.
    assert "COMMUNITY SIGNALS" in output
    assert "ENRICHMENT & CONTEXT" in output
    assert "weighted threat-feed votes" in output
    assert "registration and infrastructure details" in output

    # Untrusted text is escaped, so markup-like text is shown literally.
    assert "[bold red]literal brackets[/]" in output
    assert "abuse@example.net" in output
    assert "WHOIS port 43 · whois.ripe.net" in output

    # Footer metadata and disclaimer.
    assert "Completed in 0.7s" in output
    assert "cache enabled" in output
    assert "2026-12-29 18:30 UTC" in output
    assert "Reputation data can be stale or wrong" in output
    assert "Coverage gap" not in output
    assert "Not applicable to this IP" not in output


def test_render_report_domain_with_not_applicable_and_cached(sample_domain_report):
    output = render_ip(sample_domain_report)
    assert "example.com" in output
    assert "Domain" in output
    # The original defanged input is shown next to the normalised value.
    assert "hxxps://Example[.]COM/login" in output
    assert "←" in output
    assert "ELEVATED RISK" in output
    assert "47" in output
    assert "Suspicious or mixed signals" in output

    # Cached OTX row shows its cache tag.
    assert "(cached · 2m ago)" in output
    assert "1 from cache" in output

    # Not-applicable feeds are excluded from the community table but named in the footer.
    assert "Not applicable to this domain: AbuseIPDB, GreyNoise, IPinfo (source scope)." in output
    table_part = output.split("Not applicable to this domain")[0]
    for name in ("AbuseIPDB", "GreyNoise", "IPinfo"):
        assert name not in table_part

    # Domain context panel renders WHOIS.
    assert "WHOIS / RDAP" in output
    assert "Example Registrar, Inc. · registered 1999-01-01" in output
    assert "Registrar" in output


def test_render_report_with_unknown_consensus_and_coverage_gap(result_factory):
    from threatlens.core.consensus import compute_consensus
    from threatlens.core.models import Report

    results = [
        result_factory(
            "virustotal",
            status=STATUS_NOT_CONFIGURED,
            note="Add VIRUSTOTAL_API_KEY to enable this feed.",
        ),
        result_factory(
            "abuseipdb",
            status=STATUS_NOT_CONFIGURED,
            note="Add ABUSEIPDB_API_KEY to enable this feed.",
        ),
        result_factory("otx", status=STATUS_RATE_LIMITED, note="OTX HTTP 429: Slow down."),
        result_factory(
            "greynoise", status=STATUS_NOT_FOUND, note="Not observed by GreyNoise Community."
        ),
        result_factory("ipinfo", status=STATUS_ERROR, note="IPinfo timed out."),
        result_factory("whois", status=STATUS_NOT_FOUND, note="No WHOIS or RDAP record found."),
    ]
    report = Report(
        target=Target("8.8.8.8", "8.8.8.8", "ip", 4),
        generated_at="2026-12-29T18:30:00Z",
        elapsed_ms=12000,
        consensus=compute_consensus(results),
        sources=results,
        cache_enabled=False,
    )
    output = render_ip(report)
    assert "INSUFFICIENT DATA" in output
    assert "Not enough community threat data" in output
    assert "— / 100" in output
    assert "unknown" not in output.split("COMMUNITY SIGNALS")[0].lower().replace(
        "insufficient data", ""
    )
    assert "Confidence" in output and "NONE" in output
    assert "Feed coverage" in output and "0%" in output
    assert "Votes" in output and "0/4" in output

    # Status labels and notes.
    assert "NO KEY" in output
    assert "Add VIRUSTOTAL_API_KEY to enable this feed." in output
    assert "LIMITED" in output
    assert "OTX HTTP 429: Slow down." in output
    assert "NO RECORD" in output
    assert "ERROR" in output
    assert "IPinfo timed out." in output
    assert "4 not configured" in output or "Coverage gap" in output
    assert "VirusTotal, AbuseIPDB not configured." in output
    assert "Missing feeds are not counted as clean votes." in output
    assert "Completed in 12.0s" in output
    assert "cache disabled" in output

    # Context errors appear inside their panels.
    assert "No WHOIS or RDAP record found." in output


def test_render_report_marks_stale_and_missing_context(result_factory):
    from threatlens.core.consensus import compute_consensus
    from threatlens.core.models import Report

    results = [
        result_factory(
            "virustotal",
            score=25.0,
            summary="1/80 engines flagged it.",
            cached=True,
            stale=True,
            cache_age_seconds=7200,
            note="Live request failed (HTTP 503); showing cached data.",
            duration_ms=400,
        ),
        result_factory("abuseipdb", status="not_configured", note="Add ABUSEIPDB_API_KEY."),
        result_factory("otx", score=0.0, summary="No OTX pulses reference this indicator."),
        result_factory("greynoise", status="not_configured", note="keyless optional"),
        result_factory(
            "ipinfo",
            status="not_applicable",
            note="IPinfo geolocation only evaluates IP addresses.",
        ),
        result_factory("whois", status="not_applicable", note="not applicable"),
    ]
    report = Report(
        target=Target("8.8.8.8", "8.8.8.8", "ip", 4),
        generated_at="2026-12-29T18:30:00Z",
        elapsed_ms=900,
        consensus=compute_consensus(results),
        sources=results,
        cache_enabled=True,
    )
    output = render_ip(report)
    assert "(stale cache · 2h ago)" in output
    assert "1 stale cache" in output
    assert "1 from cache" not in output
    assert "No OTX pulses reference this indicator." in output
    assert "Not applicable to this IP: IPinfo, WHOIS / RDAP (source scope)." in output
    # Not-applicable context panels are hidden entirely; not-applicable threat rows
    # are hidden from the community table too.
    assert "geolocation only evaluates" not in output


def test_render_report_escapes_markup_from_summaries_and_names(result_factory):
    from threatlens.core.consensus import compute_consensus
    from threatlens.core.models import Report

    results = [
        result_factory(
            "virustotal",
            score=50.0,
            summary="[link=https://evil.test]click[/] [/] leaked",
            facts=[{"label": "Tag", "value": "[red]x[/]"}],
        ),
        result_factory("abuseipdb", status="not_configured", note="[bold]not a key[/]"),
        result_factory("otx", score=0.0, summary="clean"),
        result_factory("greynoise", score=0.0, summary="clean"),
        result_factory(
            "ipinfo",
            score=None,
            summary="[yellow]Location[/] summary",
            facts=[{"label": "Org", "value": "[italic]Evil[/]"}],
        ),
        result_factory(
            "whois",
            score=None,
            summary="[cyan]WHOIS[/] summary",
            facts=[{"label": "Reg", "value": "[u]X[/]"}],
        ),
    ]
    report = Report(
        target=Target("example.com", "example.com", "domain"),
        generated_at="2026-12-29T18:30:00Z",
        elapsed_ms=100,
        consensus=compute_consensus(results),
        sources=results,
        cache_enabled=True,
    )
    output = render_ip(report)
    assert "[link=https://evil.test]click[/] [/] leaked" in output
    assert "[bold]not a key[/]" in output
    assert "[yellow]Location[/] summary" in output
    assert "[italic]Evil[/]" in output
    assert "[cyan]WHOIS[/] summary" in output
    assert "[u]X[/]" in output


# ---------------------------------------------------------------------------
# Progress panel and execute_scan
# ---------------------------------------------------------------------------


def covered_provider_keys():
    return [p.key for p in build_providers(Settings.from_env())]


def test_progress_panel_states():
    settings = Settings.from_env()
    providers = build_providers(settings)
    results = {
        "virustotal": ui.SourceResult(
            source="virustotal",
            name="VirusTotal",
            category=CATEGORY_THREAT,
            status=STATUS_OK,
            score=55.0,
            cached=True,
            cache_age_seconds=125,
            duration_ms=300,
        ),
        "abuseipdb": ui.SourceResult(
            source="abuseipdb",
            name="AbuseIPDB",
            category=CATEGORY_THREAT,
            status=STATUS_ERROR,
            note="boom",
        ),
        "otx": ui.SourceResult(
            source="otx",
            name="AlienVault OTX",
            category=CATEGORY_THREAT,
            status=STATUS_OK,
            score=10.0,
            duration_ms=1450,
        ),
        "greynoise": ui.SourceResult(
            source="greynoise",
            name="GreyNoise",
            category=CATEGORY_THREAT,
            status=STATUS_OK,
            score=0.0,
            cached=True,
            stale=True,
            cache_age_seconds=7200,
        ),
        # ipinfo pending, whois pending
    }
    states: dict[str, ui.SourceResult | None] = dict.fromkeys(covered_provider_keys())
    states.update(results)
    console, buffer = make_console(width=220)
    console.print(ui.progress_panel(parse_target("8.8.8.8"), providers, states))
    output = buffer.getvalue()
    assert "Scanning 8.8.8.8" in output
    assert "IPv4 address" in output
    assert "cached 2m ago" in output
    assert "ERROR" in output
    assert "1.4s" in output
    assert "stale cache 2h ago" in output
    # Only the two providers without a state in the fixture are still pending.
    assert output.count("querying…") == 2
    assert "IPinfo" in output and "WHOIS / RDAP" in output


class FakeEngine:
    def __init__(self, report, *, terminal_progress_result=None):
        self.report = report
        self.providers = build_providers(Settings.from_env())
        self.calls: list[dict] = []
        self.closed = False
        self.terminal_progress_result = terminal_progress_result

    async def enrich(self, target, *, refresh=False, use_cache=None, on_progress=None):
        self.calls.append(
            {
                "target": target,
                "refresh": refresh,
                "use_cache": use_cache,
                "on_progress": on_progress,
            }
        )
        if on_progress is not None:
            for provider in self.providers:
                on_progress(
                    provider.key,
                    self.terminal_progress_result
                    or ui.SourceResult(
                        source=provider.key,
                        name=provider.name,
                        category=provider.category,
                        status=STATUS_OK,
                    ),
                )
        return self.report

    def close(self):
        self.closed = True


def test_execute_scan_without_progress_returns_report_directly(sample_report):
    target = parse_target("203.0.113.99")
    console, buffer = make_console()
    engine = FakeEngine(sample_report)
    report = ui.execute_scan(
        console, engine, target, refresh=True, use_cache=False, show_progress=False
    )
    assert report is sample_report
    call = engine.calls[0]
    assert call["target"] == target
    assert call["refresh"] is True
    assert call["use_cache"] is False
    assert call["on_progress"] is None
    assert buffer.getvalue() == ""


def test_execute_scan_skips_progress_on_non_terminal_console_even_if_enabled(sample_report):
    console, buffer = make_console(terminal=False)
    engine = FakeEngine(sample_report)
    report = ui.execute_scan(console, engine, parse_target("8.8.8.8"), show_progress=True)
    assert report is sample_report
    assert engine.calls[0]["on_progress"] is None
    assert buffer.getvalue() == ""


def test_execute_scan_uses_live_progress_on_terminal_console(sample_report):
    console, _buffer = make_console(terminal=True)
    engine = FakeEngine(sample_report)
    report = ui.execute_scan(console, engine, parse_target("8.8.8.8"), show_progress=True)
    assert report is sample_report
    callback = engine.calls[0]["on_progress"]
    assert callable(callback)
    # The callback updates the Live panel state without raising.
    callback("virustotal", engine.report.sources[0])


def test_execute_scan_disables_progress_on_terminal_when_requested(sample_report):
    console, buffer = make_console(terminal=True)
    engine = FakeEngine(sample_report)
    report = ui.execute_scan(console, engine, parse_target("8.8.8.8"), show_progress=False)
    assert report is sample_report
    assert engine.calls[0]["on_progress"] is None
    assert buffer.getvalue() == ""


# ---------------------------------------------------------------------------
# Sources, config, history, home, help
# ---------------------------------------------------------------------------


def test_render_sources_without_keys(isolated_env):
    console, buffer = make_console(width=220)
    ui.render_sources(console, Settings.from_env())
    output = buffer.getvalue()
    assert "DATA SOURCES" in output
    for name in (
        "VirusTotal",
        "AbuseIPDB",
        "AlienVault OTX",
        "GreyNoise",
        "IPinfo",
        "WHOIS / RDAP",
    ):
        assert name in output
    assert "Threat vote" in output
    assert "Context" in output
    assert "missing key" in output
    assert "set VIRUSTOTAL_API_KEY" in output
    assert "set ABUSEIPDB_API_KEY" in output
    assert "keyless" in output
    assert "optional IPINFO_TOKEN" in output
    assert "optional OTX_API_KEY" in output
    assert "optional GREYNOISE_API_KEY" in output
    assert "Cache TTLs:" in output
    assert "VirusTotal 15m" in output
    assert "AbuseIPDB 6h" in output
    assert "AlienVault OTX 1h" in output
    assert "GreyNoise 1h" in output
    assert "IPinfo 1d" in output
    assert "WHOIS 1d" in output
    assert "threatlens config --init" in output
    assert "IP + domain" in output and "IP only" in output


def test_render_sources_with_all_keys(isolated_env):
    settings = Settings.from_env()
    settings.virustotal_api_key = "vt"
    settings.abuseipdb_api_key = "abuse"
    settings.ipinfo_token = "ipinfo"
    settings.otx_api_key = "otx"
    settings.greynoise_api_key = "gn"
    console, buffer = make_console(width=220)
    ui.render_sources(console, settings)
    output = buffer.getvalue()
    assert "missing key" not in output
    assert "VIRUSTOTAL_API_KEY set" in output
    assert "ABUSEIPDB_API_KEY set" in output
    assert "IPINFO_TOKEN set" in output
    assert "OTX_API_KEY set" in output
    assert "GREYNOISE_API_KEY set" in output
    for secret in ("vt", "abuse", "ipinfo", "otx", "gn"):
        # Variables names contain these substrings, so only verify values are not
        # printed as standalone status labels.
        assert f"· {secret}" not in output


def test_render_config_shows_presence_origins_and_never_values(isolated_env):
    config_file = isolated_env / "config" / ".env"
    config_file.parent.mkdir(parents=True, exist_ok=True)
    config_file.write_text(
        "VIRUSTOTAL_API_KEY=super-secret-vt-value\nIPINFO_TOKEN=super-secret-ipinfo-token\n",
        encoding="utf-8",
    )
    settings = Settings.from_env()
    console, buffer = make_console(width=220)
    ui.render_config(console, settings)
    output = buffer.getvalue()
    assert "CONFIGURATION" in output
    assert "key values are never displayed" in output
    assert "VIRUSTOTAL_API_KEY" in output
    assert "ABUSEIPDB_API_KEY" in output
    assert "IPINFO_TOKEN" in output
    assert "OTX_API_KEY" in output
    assert "GREYNOISE_API_KEY" in output
    assert "Required" in output and "Optional" in output
    assert "missing" in output
    assert "not set (optional)" in output
    assert output.count("set") >= 3
    assert str(config_file) in output
    # "environment" only appears in the precedence footer, never as an origin.
    assert output.count("environment") == 1
    for secret in (
        "super-secret-vt-value",
        "super-secret-ipinfo-token",
    ):
        assert secret not in output
    assert "Paths & precedence" in output
    assert "Cache" in output and "enabled" in output
    assert str(settings.cache_path) in output
    assert str(settings.history_path) in output
    assert "Missing required keys." in output
    assert "Precedence: process environment" in output


def test_render_config_all_keys_set_and_env_origin(isolated_env, monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "env-secret-vt-123")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "env-secret-abuse-456")
    monkeypatch.setenv("OTX_API_KEY", "env-secret-otx-789")
    settings = Settings.from_env()
    console, buffer = make_console(width=220)
    ui.render_config(console, settings)
    output = buffer.getvalue()
    assert "missing" not in output
    assert "Missing required keys." not in output
    assert "environment" in output
    for secret in ("env-secret-vt-123", "env-secret-abuse-456", "env-secret-otx-789"):
        assert secret not in output


def test_render_config_loaded_files_and_disabled_cache(isolated_env):
    env_file = isolated_env / "custom.env"
    env_file.write_text("ABUSEIPDB_API_KEY=x\n", encoding="utf-8")
    settings = Settings.from_env(env=custom_env(env_file), cache_enabled=False)
    console, buffer = make_console(width=220)
    ui.render_config(console, settings)
    output = buffer.getvalue()
    assert str(env_file) in output
    assert "disabled" in output


def custom_env(env_file):
    return {"THREATLENS_ENV_FILE": str(env_file)}


def test_render_history_empty_and_populated():
    console, buffer = make_console(width=220)
    ui.render_history(console, [])
    assert "No investigations recorded yet." in buffer.getvalue()

    records = [
        {
            "timestamp": "2026-12-29T18:31:00Z",
            "ioc": "example.com",
            "type": "domain",
            "score": 47,
            "verdict": "Elevated risk",
            "level": "elevated",
            "confidence": "High",
        },
        {
            "timestamp": "2026-12-29T18:30:00Z",
            "ioc": "203.0.113.99",
            "type": "ip",
            "score": None,
            "verdict": "Insufficient data",
            "level": "unknown",
            "confidence": "None",
        },
        {
            "timestamp": "bad",
            "ioc": "8.8.8.8",
            "type": "ip",
            "score": 0,
            "verdict": "Minimal risk",
            "level": "minimal",
            "confidence": "Low",
        },
        {},
    ]
    console, buffer = make_console(width=220)
    ui.render_history(console, records)
    output = buffer.getvalue()
    assert "INVESTIGATION HISTORY" in output
    assert "example.com" in output and "Elevated risk" in output and "47" in output
    assert "203.0.113.99" in output and "Insufficient data" in output
    assert "2026-12-29 18:31" in output
    assert "—" in output
    assert "bad" in output
    assert "Minimal risk" in output
    assert "Unknown" in output


def test_render_interactive_home_missing_and_present_keys(isolated_env, monkeypatch):
    console, buffer = make_console(width=220)
    ui.render_interactive_home(console, Settings.from_env())
    output = buffer.getvalue()
    assert "THREAT" in output and "LENS" in output
    assert "IOC reputation console" in output
    assert "VirusTotal" in output and "AbuseIPDB" in output and "OTX" in output
    assert "Coverage gap:" in output
    assert "VirusTotal, AbuseIPDB not configured." in output
    assert "threatlens config --init" in output
    assert "Type help for commands or quit to exit." in output

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse")
    monkeypatch.setenv("OTX_API_KEY", "otx")
    monkeypatch.setenv("GREYNOISE_API_KEY", "gn")
    monkeypatch.setenv("IPINFO_TOKEN", "ip")
    console, buffer = make_console(width=220)
    ui.render_interactive_home(console, Settings.from_env())
    output = buffer.getvalue()
    assert "Coverage gap" not in output
    assert "ready" in output
    assert "key set" in output
    assert "token set" in output
    for secret in ("abuse",):
        assert f"● {secret}" not in output


def test_render_interactive_help():
    console, buffer = make_console(width=220)
    ui.render_interactive_help(console)
    output = buffer.getvalue()
    assert "INTERACTIVE COMMANDS" in output
    for fragment in (
        "help, ?",
        "sources",
        "config",
        "history [n]",
        "clear",
        "quit, exit, q",
        "Only one indicator is analysed at a time.",
        "2001:4860:4860::8888",
    ):
        assert fragment in output
