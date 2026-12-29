"""Interactive terminal REPL for repeated investigations."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from ..config import Settings
from ..core.targeting import TargetError, parse_target
from ..services.engine import EnrichmentEngine
from ..services.history import HistoryStore
from ..ui import (
    C_CYAN,
    C_MUTED,
    C_ORANGE,
    C_RED,
    C_TEXT,
    C_YELLOW,
    execute_scan,
    render_config,
    render_history,
    render_interactive_help,
    render_interactive_home,
    render_report,
    render_sources,
)

_HISTORY_USAGE = ("Usage: ", f"bold {C_YELLOW}"), ("history [n]  (n is 1–100)", C_TEXT)


def _history_limit(pieces: list[str]) -> int | None:
    """Return the requested history limit, or ``None`` when the syntax is invalid."""
    if len(pieces) == 1:
        return 10
    if len(pieces) != 2 or not pieces[1].isdigit():
        return None
    limit = int(pieces[1])
    return limit if 1 <= limit <= 100 else None


def run_interactive(console: Console, settings: Settings) -> int:
    engine = EnrichmentEngine(settings)
    history_store = HistoryStore(settings.history_path)
    render_interactive_home(console, settings)
    try:
        while True:
            try:
                raw = console.input(f"\n[bold {C_CYAN}]ioc[/][{C_MUTED}] › [/]").strip()
            except EOFError:
                console.print(f"\n[{C_MUTED}]bye.[/]")
                break
            except KeyboardInterrupt:
                console.print(f"\n[{C_MUTED}]Use quit or Ctrl-D to exit.[/]")
                continue

            if not raw:
                continue
            lowered = raw.lower()

            if lowered in {"quit", "exit", "q"}:
                console.print(f"[{C_MUTED}]bye.[/]")
                break
            if lowered in {"help", "?", "h"}:
                render_interactive_help(console)
                continue
            if lowered in {"clear", "cls"}:
                console.clear()
                render_interactive_home(console, settings)
                continue
            if lowered in {"sources", "source"}:
                render_sources(console, settings)
                continue
            if lowered in {"config", "status"}:
                render_config(console, settings)
                continue
            if lowered == "history" or lowered.startswith("history "):
                limit = _history_limit(lowered.split())
                if limit is None:
                    console.print(Text.assemble(*_HISTORY_USAGE))
                    continue
                render_history(console, history_store.recent(limit))
                continue

            try:
                target = parse_target(raw)
            except TargetError as exc:
                console.print(
                    Text.assemble(("Invalid indicator  ", f"bold {C_RED}"), (str(exc), C_TEXT))
                )
                continue

            try:
                report = execute_scan(console, engine, target)
            except KeyboardInterrupt:
                console.print(Text("Scan cancelled.", style=C_ORANGE))
                continue
            except Exception as exc:  # keep the interactive loop alive
                console.print(
                    Text.assemble(
                        ("Scan failed  ", f"bold {C_RED}"),
                        (f"{type(exc).__name__}: {exc}", C_TEXT),
                    )
                )
                continue

            console.print()
            render_report(console, report)
            history_store.append(report)
    finally:
        engine.cache.close()
    return 0
