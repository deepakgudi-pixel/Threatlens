"""Live progress panel shown while providers are queried."""

from __future__ import annotations

import asyncio

from rich import box
from rich.console import Console, RenderableType
from rich.live import Live
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from ..core.models import STATUS_OK, Report, SourceResult, Target
from ..core.time import format_age
from ..providers import BaseProvider
from ..services.engine import EnrichmentEngine
from .formatting import format_seconds
from .theme import C_BRIGHT, C_CYAN, C_MUTED, STATUS_LABELS

_SIGNAL_SPINNER = Spinner("dots", style=C_CYAN)


def progress_panel(
    target: Target,
    providers: list[BaseProvider],
    states: dict[str, SourceResult | None],
) -> Panel:
    table = Table.grid(padding=(0, 1), expand=True)
    table.add_column(width=2, no_wrap=True)
    table.add_column(ratio=1)
    table.add_column(justify="right", no_wrap=True)

    for provider in providers:
        result = states.get(provider.key)
        if result is None:
            table.add_row(
                _SIGNAL_SPINNER,
                Text(provider.name, style=f"bold {C_BRIGHT}"),
                Text("querying…", style=C_MUTED),
            )
            continue
        label, color = STATUS_LABELS.get(result.status, (result.status.upper(), C_MUTED))
        extras: list[str] = []
        if result.cached:
            age = format_age(result.cache_age_seconds)
            if result.stale:
                extras.append(f"stale cache {age}".strip())
            else:
                extras.append(f"cached {age}".strip())
        elif result.duration_ms is not None and result.status == STATUS_OK:
            extras.append(format_seconds(result.duration_ms))
        status = Text.assemble((label, f"bold {color}"))
        if extras:
            status.append("  " + " · ".join(extras), style=C_MUTED)
        table.add_row(
            Text("●", style=color),
            Text(provider.name, style=f"bold {C_BRIGHT}"),
            status,
        )

    title = Text.assemble(
        ("Scanning ", C_MUTED),
        (target.value, f"bold {C_BRIGHT}"),
        (f"  ·  {target.label}", C_MUTED),
    )
    return Panel(
        table,
        title=title,
        title_align="left",
        box=box.ROUNDED,
        border_style=C_CYAN,
        padding=(1, 2),
    )


def execute_scan(
    console: Console,
    engine: EnrichmentEngine,
    target: Target,
    *,
    refresh: bool = False,
    use_cache: bool | None = None,
    show_progress: bool = True,
) -> Report:
    """Run an investigation, showing a live panel only on an interactive terminal."""
    if not show_progress or not console.is_terminal:
        return asyncio.run(engine.enrich(target, refresh=refresh, use_cache=use_cache))

    states: dict[str, SourceResult | None] = {p.key: None for p in engine.providers}

    def on_progress(key: str, result: SourceResult) -> None:
        states[key] = result

    async def runner() -> Report:
        def render() -> RenderableType:
            return progress_panel(target, engine.providers, states)

        with Live(
            render(),
            console=console,
            refresh_per_second=12,
            transient=True,
        ):
            return await engine.enrich(
                target,
                refresh=refresh,
                use_cache=use_cache,
                on_progress=on_progress,
            )

    return asyncio.run(runner())
