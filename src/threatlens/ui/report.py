"""Rendering of one-shot and interactive investigation reports."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group, RenderableType
from rich.markup import escape as esc
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ..core.models import (
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_CONFIGURED,
    STATUS_OK,
    Report,
    SourceResult,
)
from ..core.text import truncate
from .formatting import (
    cache_tag,
    format_timestamp,
    make_bar,
    section_header,
    signal_color,
)
from .theme import (
    C_BORDER,
    C_BRIGHT,
    C_CYAN,
    C_MUTED,
    C_TEXT,
    C_YELLOW,
    CONF_STYLES,
    LEVEL_COLORS,
    LEVEL_STYLES,
    STATUS_LABELS,
    STATUS_NOTE_STYLES,
)


def _target_panel(report: Report) -> Panel:
    target = report.target
    consensus = report.consensus
    level_style = LEVEL_STYLES.get(consensus.level, LEVEL_STYLES["unknown"])
    level_color = LEVEL_COLORS.get(consensus.level, C_MUTED)
    border_style = level_color if consensus.level != "unknown" else C_BORDER

    target_line = Text.assemble(
        (target.value, f"bold {C_BRIGHT}"),
        (f"  ·  {target.label}", C_MUTED),
    )
    normalized_input = target.input.strip() if target.input else ""
    if normalized_input and normalized_input.lower() != target.value.lower():
        target_line.append("   ←  ", style=C_BORDER)
        target_line.append(truncate(normalized_input, 64), style=f"italic {C_MUTED}")

    grid = Table.grid(expand=True, padding=(1, 2))
    grid.add_column(ratio=1, vertical="middle")
    grid.add_column(justify="right", vertical="middle")

    # Headline comes from the consensus level so the UI and JSON stay consistent.
    headlines = {
        "high": "Strong malicious consensus",
        "elevated": "Suspicious or mixed signals",
        "low": "Weak or isolated signals",
        "minimal": "No meaningful malicious signals",
        "unknown": "Not enough community threat data",
    }
    left = Text.assemble(
        (consensus.verdict.upper(), level_style),
        ("\n", ""),
        (headlines.get(consensus.level, "Community assessment"), f"bold {C_BRIGHT}"),
    )

    bar = make_bar(consensus.score, 24)
    if consensus.score is None:
        score_markup = f"[{C_MUTED}]— / 100[/]"
    else:
        score_markup = f"[bold {level_color}]{consensus.score:>3}[/][{C_MUTED}] / 100[/]"
    right = Text.from_markup(
        f"[{level_color}]{bar}[/]\n{score_markup}",
        justify="right",
    )
    grid.add_row(left, right)

    confidence_style = CONF_STYLES.get(consensus.confidence, CONF_STYLES["None"])
    meta = Text.assemble(
        ("Confidence ", C_MUTED),
        (consensus.confidence.upper(), confidence_style),
        ("   ·   Feed coverage ", C_MUTED),
        (f"{consensus.coverage:.0%}", f"bold {C_BRIGHT}"),
        ("   ·   Votes ", C_MUTED),
        (f"{consensus.votes}/{consensus.applicable_sources}", f"bold {C_BRIGHT}"),
    )

    explanation = Text(consensus.explanation, style=C_TEXT)

    parts: list[RenderableType] = [
        target_line,
        Text(""),
        grid,
        Text(""),
        meta,
        Text(""),
        explanation,
    ]

    missing = [
        result.name for result in report.threat_sources if result.status == STATUS_NOT_CONFIGURED
    ]
    if missing:
        parts.append(Text(""))
        parts.append(
            Text.assemble(
                ("Coverage gap  ", f"bold {C_YELLOW}"),
                (
                    f"{', '.join(missing)} not configured. Add API keys to .env or run ",
                    C_YELLOW,
                ),
                ("threatlens config --init", f"bold {C_CYAN}"),
                (". Missing feeds are not counted as clean votes.", C_YELLOW),
            )
        )

    return Panel(
        Group(*parts),
        box=box.ROUNDED,
        border_style=border_style,
        padding=(1, 2),
    )


def _community_table(report: Report) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        expand=True,
        padding=(0, 1),
        header_style=f"bold {C_MUTED}",
    )
    table.add_column("THREAT FEED", no_wrap=True, min_width=15)
    table.add_column("WEIGHT", justify="right", no_wrap=True, width=7)
    table.add_column("SIGNAL /100", justify="right", no_wrap=True, width=12)
    table.add_column("EVIDENCE", ratio=1, overflow="fold")

    breakdown = {item["source"]: item for item in report.consensus.breakdown}
    for result in report.threat_sources:
        if result.status == STATUS_NOT_APPLICABLE:
            continue
        weight = breakdown.get(result.source, {}).get("weight", 0.0)
        weight_text = f"{round(float(weight) * 100):d}%"

        if result.has_vote and result.score is not None:
            color = signal_color(result.score)
            signal: Text | str = Text.assemble(
                (f"{round(result.score):>3}", f"bold {color}"),
                (" /100", C_MUTED),
            )
            evidence = esc(result.summary or "Vote returned.") + cache_tag(result)
        else:
            label, color = STATUS_LABELS.get(result.status, (result.status.upper(), C_MUTED))
            signal = Text(label, style=f"bold {color}")
            note = result.note or result.summary or "No usable vote returned."
            if result.status == STATUS_NOT_CONFIGURED:
                evidence = f"[{C_YELLOW}]{esc(note)}[/]"
            else:
                evidence = f"[{STATUS_NOTE_STYLES.get(result.status, C_MUTED)}]{esc(note)}[/]"

        table.add_row(
            Text(result.name, style=f"bold {C_BRIGHT}"),
            Text(weight_text, style=C_MUTED),
            signal,
            Text.from_markup(evidence),
        )
    return table


def _facts_grid(facts: list[dict[str, str]]) -> Table:
    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(style=C_MUTED, width=15, no_wrap=True)
    grid.add_column(ratio=1, style=C_TEXT, overflow="fold")
    for fact in facts:
        grid.add_row(Text(fact["label"]), Text(fact["value"]))
    return grid


def _context_panel(result: SourceResult) -> Panel:
    label, color = STATUS_LABELS.get(result.status, (result.status.upper(), C_MUTED))
    title_markup = (
        f"[bold {C_BRIGHT}]{esc(result.name)}[/]  [{color}]{esc(label)}[/]{cache_tag(result)}"
    )
    if result.status == STATUS_OK:
        border_style = C_BORDER
        parts: list[RenderableType] = []
        if result.summary:
            parts.append(Text(result.summary, style=f"bold {C_BRIGHT}"))
        if result.facts:
            if parts:
                parts.append(Text(""))
            parts.append(_facts_grid(result.facts))
        if not parts:
            parts.append(Text("Context retrieved.", style=C_MUTED))
    else:
        border_style = STATUS_NOTE_STYLES.get(result.status, C_BORDER)
        text = result.note or result.summary or "No context available."
        parts = [Text(text, style=C_TEXT)]
    return Panel(
        Group(*parts),
        title=title_markup,
        title_align="left",
        box=box.ROUNDED,
        border_style=border_style,
        padding=(0, 2),
        expand=True,
    )


def _footer(console: Console, report: Report) -> None:
    cached_count = sum(1 for r in report.sources if r.cached and not r.stale)
    stale_count = sum(1 for r in report.sources if r.stale)
    parts = [f"Completed in {report.elapsed_ms / 1000:.1f}s"]
    if cached_count:
        parts.append(f"{cached_count} from cache")
    if stale_count:
        parts.append(f"{stale_count} stale cache")
    parts.append("cache enabled" if report.cache_enabled else "cache disabled")
    meta = " · ".join(parts)

    console.print(Rule(style=C_BORDER))
    console.print(
        Text.assemble(
            (meta, C_MUTED),
            ("  ·  ", C_BORDER),
            (format_timestamp(report.generated_at), C_MUTED),
        )
    )
    not_applicable = [
        result.name for result in report.sources if result.status == STATUS_NOT_APPLICABLE
    ]
    if not_applicable:
        console.print(
            Text(
                f"Not applicable to this {'IP' if report.target.is_ip else 'domain'}: "
                f"{', '.join(not_applicable)} (source scope).",
                style=C_MUTED,
            )
        )
    console.print(
        Text(
            "Reputation data can be stale or wrong. Corroborate before blocking or reporting. "
            "Signals are normalised to 0–100; see README → How consensus works.",
            style=C_MUTED,
        )
    )


def render_report(console: Console, report: Report) -> None:
    """Print the complete investigation report."""
    console.print(_target_panel(report))
    console.print()
    console.print(section_header("Community signals", "weighted threat-feed votes"))
    console.print(_community_table(report))

    context_sources = [
        result for result in report.context_sources if result.status != STATUS_NOT_APPLICABLE
    ]
    if context_sources:
        console.print()
        console.print(
            section_header(
                "Enrichment & context",
                "registration and infrastructure details — not scored",
            )
        )
        for index, result in enumerate(context_sources):
            if index:
                console.print()
            console.print(_context_panel(result))

    console.print()
    _footer(console, report)
