"""Non-report screens: banner, home, help, sources, configuration, history."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console, Group, RenderableType
from rich.markup import escape as esc
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..config import Settings
from ..core.models import CATEGORY_THREAT
from ..providers import build_providers
from .formatting import format_timestamp, format_ttl, section_header
from .theme import (
    C_BORDER,
    C_BRIGHT,
    C_CYAN,
    C_GREEN,
    C_MUTED,
    C_ORANGE,
    C_TEXT,
    C_YELLOW,
    CONF_STYLES,
    LEVEL_COLORS,
    LEVEL_STYLES,
)


def print_banner(console: Console) -> None:
    title = Text.assemble(
        ("THREAT", f"bold {C_CYAN}"),
        ("LENS", f"bold {C_BRIGHT}"),
        ("   IOC reputation console", C_MUTED),
    )
    subtitle = Text(
        "Community-weighted threat intelligence for IP addresses and domains",
        style=C_TEXT,
    )
    console.print(
        Panel(
            Group(title, subtitle),
            box=box.ROUNDED,
            border_style=C_CYAN,
            padding=(0, 2),
        )
    )


def _source_chip(name: str, state: str, color: str) -> str:
    return f"[{color}]●[/] [bold {C_BRIGHT}]{esc(name)}[/] [{C_MUTED}]{esc(state)}[/]"


def render_interactive_home(console: Console, settings: Settings) -> None:
    print_banner(console)
    chips: list[str] = []
    missing_required: list[str] = []

    vt_ok = bool(settings.virustotal_api_key)
    chips.append(
        _source_chip("VirusTotal", "ready" if vt_ok else "no key", C_GREEN if vt_ok else C_YELLOW)
    )
    abuse_ok = bool(settings.abuseipdb_api_key)
    chips.append(
        _source_chip(
            "AbuseIPDB", "ready" if abuse_ok else "no key", C_GREEN if abuse_ok else C_YELLOW
        )
    )
    if not vt_ok:
        missing_required.append("VirusTotal")
    if not abuse_ok:
        missing_required.append("AbuseIPDB")
    chips.append(
        _source_chip(
            "OTX",
            "key set" if settings.otx_api_key else "keyless",
            C_GREEN if settings.otx_api_key else C_CYAN,
        )
    )
    chips.append(
        _source_chip(
            "GreyNoise",
            "key set" if settings.greynoise_api_key else "keyless",
            C_GREEN if settings.greynoise_api_key else C_CYAN,
        )
    )
    chips.append(
        _source_chip(
            "IPinfo",
            "token set" if settings.ipinfo_token else "keyless",
            C_GREEN if settings.ipinfo_token else C_CYAN,
        )
    )
    chips.append(_source_chip("WHOIS / RDAP", "ready", C_GREEN))

    lines: list[RenderableType] = [Text.from_markup("   ".join(chips))]
    if missing_required:
        lines.append(Text(""))
        lines.append(
            Text.assemble(
                ("Coverage gap: ", f"bold {C_YELLOW}"),
                (f"{', '.join(missing_required)} not configured. ", C_YELLOW),
                ("Add keys to .env or run ", C_MUTED),
                ("threatlens config --init", f"bold {C_CYAN}"),
                (".", C_MUTED),
            )
        )

    console.print(
        Panel(
            Group(*lines),
            box=box.ROUNDED,
            border_style=C_BORDER,
            padding=(0, 2),
            title=f"[{C_MUTED}] sources [/]",
            title_align="left",
        )
    )
    console.print(
        Text.assemble(
            ("Paste an IP, domain, URL, or defanged IOC. Type ", C_MUTED),
            ("help", f"bold {C_BRIGHT}"),
            (" for commands or ", C_MUTED),
            ("quit", f"bold {C_BRIGHT}"),
            (" to exit.", C_MUTED),
        )
    )


def render_interactive_help(console: Console) -> None:
    console.print()
    table = Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        header_style=f"bold {C_MUTED}",
        expand=True,
    )
    table.add_column("COMMAND", style=f"bold {C_BRIGHT}", no_wrap=True, width=15)
    table.add_column("WHAT IT DOES", style=C_TEXT)
    for command, description in (
        ("help, ?", "Show this command list"),
        ("sources", "List data sources, roles, weights, and key status"),
        ("config", "Show key presence and configuration/cache paths"),
        ("history [n]", "Show recent investigations (default 10, max 100)"),
        ("clear", "Clear the screen and redraw the header"),
        ("quit, exit, q", "Leave ThreatLens"),
    ):
        # Text() keeps brackets such as "history [n]" from being parsed as markup.
        table.add_row(Text(command), description)
    console.print(section_header("Interactive commands"))
    console.print(table)
    console.print()
    console.print(
        Text(
            "Accepted indicators: 8.8.8.8 · 2001:4860:4860::8888 · example.com · "
            "https://example.com/path · hxxps://evil[.]example[.]com/login",
            style=C_MUTED,
        )
    )
    console.print(
        Text(
            "Only one indicator is analysed at a time. Input is normalised before lookup.",
            style=C_MUTED,
        )
    )


def render_sources(console: Console, settings: Settings) -> None:
    providers = build_providers(settings)
    table = Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        expand=True,
        padding=(0, 1),
        header_style=f"bold {C_MUTED}",
    )
    table.add_column("SOURCE", no_wrap=True, min_width=15)
    table.add_column("ROLE", no_wrap=True, width=11)
    table.add_column("SCOPE", no_wrap=True, width=11)
    table.add_column("WEIGHT", justify="right", no_wrap=True, width=7)
    table.add_column("ACCESS", ratio=1)
    table.add_column("STATUS", ratio=1)

    required_keys = {"virustotal", "abuseipdb"}
    for provider in providers:
        role = "Threat vote" if provider.category == CATEGORY_THREAT else "Context"
        role_style = C_ORANGE if provider.category == CATEGORY_THREAT else C_CYAN
        weight = f"{round(provider.weight * 100):d}%" if provider.weight else "—"
        configured = settings.configured(provider.env_var) if provider.env_var else True
        if not provider.env_var:
            status = f"[{C_GREEN}]ready[/] [{C_MUTED}]· keyless[/]"
        elif provider.key in required_keys and not configured:
            status = f"[bold {C_YELLOW}]missing key[/] [{C_MUTED}]· set {esc(provider.env_var)}[/]"
        elif configured:
            status = f"[{C_GREEN}]ready[/] [{C_MUTED}]· {esc(provider.env_var)} set[/]"
        else:
            status = (
                f"[{C_GREEN}]ready[/] [{C_MUTED}]· keyless (optional {esc(provider.env_var)})[/]"
            )
        table.add_row(
            Text(provider.name, style=f"bold {C_BRIGHT}"),
            Text(role, style=role_style),
            Text(provider.scope, style=C_TEXT),
            Text(weight, style=C_MUTED),
            Text(provider.access, style=C_MUTED),
            Text.from_markup(status),
        )

    console.print()
    console.print(
        section_header("Data sources", "threat feeds vote; context sources are never scored")
    )
    console.print(table)
    console.print()
    ttl_line = "  ·  ".join(
        f"{provider.name.split(' / ')[0]} {format_ttl(provider.ttl_seconds)}"
        for provider in providers
    )
    console.print(Text(f"Cache TTLs:  {ttl_line}", style=C_MUTED))
    console.print(
        Text(
            "Threat-feed weights are relative and re-normalised over the feeds that return a vote. "
            "IP-only feeds are excluded for domains.",
            style=C_MUTED,
        )
    )
    console.print()
    console.print(
        Text.assemble(
            ("Next step: ", f"bold {C_BRIGHT}"),
            ("run ", C_MUTED),
            ("threatlens config --init", f"bold {C_CYAN}"),
            (" to create a .env template, then add your keys.", C_MUTED),
        )
    )


def _config_paths_panel(settings: Settings) -> Panel:
    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(style=C_MUTED, width=15, no_wrap=True)
    grid.add_column(ratio=1, style=C_TEXT, overflow="fold")
    loaded = ", ".join(str(path) for path in settings.loaded_env_files) or "none"
    cache_state = "enabled" if settings.cache_enabled else "disabled"
    grid.add_row("Config .env", Text(str(settings.config_env_path)))
    grid.add_row("Loaded .env", Text(loaded))
    grid.add_row("Cache", Text(f"{settings.cache_path}  ·  {cache_state}"))
    grid.add_row("History", Text(str(settings.history_path)))
    return Panel(
        grid,
        title=f"[bold {C_BRIGHT}]Paths & precedence[/]",
        title_align="left",
        box=box.ROUNDED,
        border_style=C_BORDER,
        padding=(0, 2),
        expand=True,
    )


def render_config(console: Console, settings: Settings) -> None:
    rows = [
        ("VIRUSTOTAL_API_KEY", "Required", settings.virustotal_api_key),
        ("ABUSEIPDB_API_KEY", "Required", settings.abuseipdb_api_key),
        ("IPINFO_TOKEN", "Optional", settings.ipinfo_token),
        ("OTX_API_KEY", "Optional", settings.otx_api_key),
        ("GREYNOISE_API_KEY", "Optional", settings.greynoise_api_key),
    ]
    table = Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        expand=True,
        padding=(0, 1),
        header_style=f"bold {C_MUTED}",
    )
    table.add_column("ENVIRONMENT VARIABLE", no_wrap=True, min_width=21)
    table.add_column("NEED", no_wrap=True, width=9)
    table.add_column("STATUS", no_wrap=True, width=18)
    table.add_column("SOURCE", ratio=1, overflow="fold")
    for variable, need, value in rows:
        is_set = bool(value)
        if is_set:
            status = Text("set", style=f"bold {C_GREEN}")
            origin = settings.env_origins.get(variable, "not set")
        elif need == "Required":
            status = Text("missing", style=f"bold {C_YELLOW}")
            origin = "—"
        else:
            status = Text("not set (optional)", style=C_MUTED)
            origin = "—"
        table.add_row(
            Text(variable, style=f"bold {C_BRIGHT}"),
            Text(need, style=C_MUTED),
            status,
            Text(origin, style=C_MUTED),
        )

    console.print()
    console.print(
        section_header("Configuration", "key values are never displayed — only presence and source")
    )
    console.print(table)
    console.print()
    console.print(_config_paths_panel(settings))
    missing_required = not settings.virustotal_api_key or not settings.abuseipdb_api_key
    console.print()
    if missing_required:
        console.print(
            Text.assemble(
                ("Missing required keys. ", f"bold {C_YELLOW}"),
                ("Run ", C_MUTED),
                ("threatlens config --init", f"bold {C_CYAN}"),
                (" and add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY.", C_MUTED),
            )
        )
    console.print(
        Text(
            "Precedence: process environment → THREATLENS_ENV_FILE → ./.env → "
            "~/.config/threatlens/.env (first value found wins).",
            style=C_MUTED,
        )
    )


def render_history(console: Console, records: list[dict[str, Any]]) -> None:
    console.print()
    console.print(section_header("Investigation history", "most recent first"))
    if not records:
        console.print(
            Text(
                "No investigations recorded yet. Run threatlens <ip-or-domain>.",
                style=C_MUTED,
            )
        )
        return
    table = Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        expand=True,
        padding=(0, 1),
        header_style=f"bold {C_MUTED}",
    )
    table.add_column("WHEN (UTC)", no_wrap=True, width=16)
    table.add_column("INDICATOR", ratio=1, no_wrap=True, overflow="ellipsis")
    table.add_column("TYPE", no_wrap=True, width=6)
    table.add_column("SCORE", justify="right", no_wrap=True, width=5)
    table.add_column("VERDICT", no_wrap=True, width=18)
    table.add_column("CONF.", no_wrap=True, width=6)

    for record in records:
        level = str(record.get("level") or "unknown")
        score = record.get("score")
        score_text = "—" if score is None else str(score)
        score_color = LEVEL_COLORS.get(level, C_MUTED) if score is not None else C_MUTED
        confidence = str(record.get("confidence") or "None")
        table.add_row(
            Text(
                format_timestamp(str(record.get("timestamp") or ""), "%Y-%m-%d %H:%M"),
                style=C_MUTED,
            ),
            Text(str(record.get("ioc") or "—"), style=f"bold {C_BRIGHT}"),
            Text(str(record.get("type") or "—"), style=C_MUTED),
            Text(score_text, style=f"bold {score_color}"),
            Text(
                str(record.get("verdict") or "Unknown"),
                style=LEVEL_STYLES.get(level, LEVEL_STYLES["unknown"]),
            ),
            Text(confidence, style=CONF_STYLES.get(confidence, C_MUTED)),
        )
    console.print(table)
