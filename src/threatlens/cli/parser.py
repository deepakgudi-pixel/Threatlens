"""Argument parser construction and argv normalisation."""

from __future__ import annotations

import argparse
import math
from collections.abc import Sequence

from .. import __version__

COMMANDS = frozenset({"scan", "sources", "config", "history", "clear-cache"})

EPILOG = """examples:
  threatlens                                   launch the interactive console
  threatlens 8.8.8.8                           one-shot IP investigation
  threatlens example.com --json                machine-readable report on stdout
  threatlens 2606:4700:4700::1111              IPv6 is supported
  threatlens 'hxxps://evil[.]example[.]com/x'  defanged input is cleaned automatically
  threatlens example.com --refresh             bypass fresh cache entries
  threatlens sources                           show data sources and key status
  threatlens config --init                     create a .env template
  threatlens history --limit 20                review recent investigations
  threatlens clear-cache                       delete cached provider responses

Typical first run:
  1. threatlens config --init
  2. Add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY to ~/.config/threatlens/.env
  3. threatlens
"""


def timeout_arg(value: str) -> float:
    """argparse type: per-request timeout in seconds, bounded to 1..120."""
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number of seconds") from exc
    if not math.isfinite(number) or number < 1 or number > 120:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 120 seconds")
    return number


def positive_int(value: str) -> int:
    """argparse type: history limit, bounded to 1..500."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    if number < 1 or number > 500:
        raise argparse.ArgumentTypeError("must be between 1 and 500")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description=(
            "ThreatLens — investigate an IP address or domain in the terminal using "
            "VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, IPinfo, and WHOIS/RDAP."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"threatlens {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = subparsers.add_parser(
        "scan",
        help="enrich an IP or domain (default when COMMAND is omitted)",
        description=(
            "Enrich one IP address or domain. Omit IOC to start the interactive terminal console."
        ),
    )
    scan.add_argument(
        "ioc",
        nargs="?",
        help="IP address, domain, URL, or defanged IOC",
    )
    scan.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON on stdout (no banner or progress)",
    )
    scan.add_argument(
        "--refresh",
        action="store_true",
        help="ignore fresh cached entries and query every source again",
    )
    scan.add_argument(
        "--no-cache",
        action="store_true",
        help="do not read from or write to the local response cache",
    )
    scan.add_argument(
        "--timeout",
        type=timeout_arg,
        default=None,
        metavar="SECONDS",
        help="per-request timeout from 1 to 120 seconds (default 20)",
    )

    subparsers.add_parser(
        "sources",
        help="show sources, roles, weights, and key status",
    )

    config = subparsers.add_parser(
        "config",
        help="show key presence and paths, or create a .env template",
    )
    config.add_argument(
        "--init",
        action="store_true",
        help="create a commented .env template if one does not already exist",
    )

    history = subparsers.add_parser(
        "history",
        help="show recent investigations stored locally",
    )
    history.add_argument(
        "--limit",
        type=positive_int,
        default=15,
        metavar="N",
        help="number of records to show, 1–500 (default 15)",
    )
    history.add_argument(
        "--json",
        action="store_true",
        help="print history records as JSON",
    )

    subparsers.add_parser(
        "clear-cache",
        help="delete all cached provider responses",
    )
    return parser


def normalise_argv(argv: Sequence[str]) -> list[str]:
    """Insert the implicit ``scan`` command and map ``help [command]``."""
    args = list(argv)
    if not args:
        return args
    first = args[0]
    if first in {"-h", "--help", "--version"}:
        return args
    if first == "help":
        if len(args) > 1 and args[1] in COMMANDS:
            return [args[1], "--help"]
        return ["--help"]
    if first in COMMANDS:
        return args
    # Default command is scan, so `threatlens 8.8.8.8 --json` works.
    return ["scan", *args]
