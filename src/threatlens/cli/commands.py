"""One-shot CLI command handlers."""

from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console
from rich.markup import escape as esc
from rich.text import Text

from ..config import Settings, config_env_path, init_config_file
from ..core.targeting import TargetError, parse_target
from ..services.cache import Cache
from ..services.engine import EnrichmentEngine
from ..services.history import HistoryStore
from ..ui import (
    C_BRIGHT,
    C_GREEN,
    C_MUTED,
    C_TEXT,
    C_YELLOW,
    execute_scan,
    render_config,
    render_history,
    render_report,
    render_sources,
)
from .parser import build_parser


def build_runtime_settings(args: argparse.Namespace) -> Settings:
    """Build settings for a scan, applying ``--timeout`` and ``--no-cache``."""
    return Settings.from_env(
        timeout=getattr(args, "timeout", None),
        cache_enabled=not bool(getattr(args, "no_cache", False)),
    )


def cmd_scan(
    args: argparse.Namespace,
    console: Console,
    err_console: Console,
) -> int:
    if args.ioc is None:
        if args.json:
            err_console.print("[bold red]error:[/] --json requires an IP address or domain.")
            return 2
        build_parser().print_help()
        return 0

    try:
        target = parse_target(args.ioc)
    except TargetError as exc:
        err_console.print(f"[bold red]Invalid indicator:[/] {esc(str(exc))}")
        return 2

    settings = build_runtime_settings(args)
    engine = EnrichmentEngine(settings)
    history_store = HistoryStore(settings.history_path)
    try:
        try:
            report = execute_scan(
                console,
                engine,
                target,
                refresh=args.refresh,
                use_cache=not args.no_cache,
                show_progress=not args.json,
            )
        except KeyboardInterrupt:
            err_console.print("[#fb923c]Scan cancelled.[/]")
            return 130
        except Exception as exc:  # defensive top-level boundary
            err_console.print(
                f"[bold red]Investigation failed:[/] {esc(f'{type(exc).__name__}: {exc}')}"
            )
            return 1
        history_store.append(report)
    finally:
        engine.cache.close()

    if args.json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        render_report(console, report)
    return 0


def cmd_sources(console: Console) -> int:
    settings = Settings.from_env()
    render_sources(console, settings)
    return 0


def cmd_config(args: argparse.Namespace, console: Console) -> int:
    if args.init:
        path = config_env_path()
        try:
            target, created = init_config_file(path)
        except OSError as exc:
            console.print(f"[bold red]Could not create config file:[/] {esc(str(exc))}")
            return 1
        if created:
            console.print(
                Text.assemble(
                    ("Created ", C_GREEN),
                    (str(target), f"bold {C_BRIGHT}"),
                    (" (mode 600).", C_MUTED),
                )
            )
            console.print(
                Text(
                    "Add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY to that file. "
                    "Process environment variables take precedence over .env values.",
                    style=C_MUTED,
                )
            )
        else:
            console.print(
                Text.assemble(
                    ("Config already exists: ", C_YELLOW),
                    (str(target), f"bold {C_BRIGHT}"),
                    (" — left unchanged.", C_MUTED),
                )
            )
            console.print(
                Text(
                    "Run `threatlens config` to see which variables are set without revealing values.",
                    style=C_MUTED,
                )
            )
        return 0
    settings = Settings.from_env()
    render_config(console, settings)
    return 0


def cmd_history(
    args: argparse.Namespace,
    console: Console,
) -> int:
    settings = Settings.from_env()
    records = HistoryStore(settings.history_path).recent(args.limit)
    if args.json:
        sys.stdout.write(json.dumps(records, indent=2, ensure_ascii=False) + "\n")
    else:
        render_history(console, records)
    return 0


def cmd_clear_cache(console: Console, err_console: Console) -> int:
    settings = Settings.from_env()
    cache = Cache(settings.cache_path, enabled=True)
    try:
        if not cache.available:
            err_console.print(
                f"[bold red]Cache unavailable:[/] {esc(cache.error or 'could not open the cache database')}"
            )
            return 1
        removed = cache.clear()
    finally:
        cache.close()
    word = "entry" if removed == 1 else "entries"
    console.print(
        Text.assemble(
            ("Cleared ", C_GREEN),
            (f"{removed} cached {word}", f"bold {C_BRIGHT}"),
            (" from ", C_MUTED),
            (str(settings.cache_path), C_TEXT),
            (".", C_MUTED),
        )
    )
    return 0
