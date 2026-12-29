"""Command-line entry point for ThreatLens."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from rich.console import Console

from ..config import Settings
from .commands import (
    build_runtime_settings,
    cmd_clear_cache,
    cmd_config,
    cmd_history,
    cmd_scan,
    cmd_sources,
)
from .interactive import run_interactive as _interactive
from .parser import build_parser
from .parser import normalise_argv as _normalise_argv

__all__ = ["main"]


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, dispatch to a subcommand, and return the process exit code."""
    console = Console(highlight=False, emoji=False)
    err_console = Console(stderr=True, highlight=False, emoji=False)
    raw_args = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(_normalise_argv(raw_args))

    if args.command is None:
        if not raw_args and sys.stdin.isatty():
            return _interactive(console, Settings.from_env())
        parser.print_help()
        return 0
    if args.command == "scan":
        if args.ioc is None and not args.json and sys.stdin.isatty():
            return _interactive(console, build_runtime_settings(args))
        return cmd_scan(args, console, err_console)
    if args.command == "sources":
        return cmd_sources(console)
    if args.command == "config":
        return cmd_config(args, console)
    if args.command == "history":
        return cmd_history(args, console)
    if args.command == "clear-cache":
        return cmd_clear_cache(console, err_console)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
