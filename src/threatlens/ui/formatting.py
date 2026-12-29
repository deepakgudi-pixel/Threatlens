"""Pure formatting helpers shared by the Rich renderers."""

from __future__ import annotations

from datetime import datetime

from rich.text import Text

from ..core.models import SourceResult
from ..core.time import format_age
from .theme import C_BRIGHT, C_CYAN, C_GREEN, C_MUTED, C_ORANGE, C_RED, C_YELLOW


def signal_color(score: float | None) -> str:
    if score is None:
        return C_MUTED
    if score >= 70:
        return C_RED
    if score >= 35:
        return C_ORANGE
    if score >= 12:
        return C_YELLOW
    return C_GREEN


def make_bar(score: float | None, width: int = 24) -> str:
    if score is None:
        return "░" * width
    value = max(0, min(100, round(score)))
    filled = round((value / 100.0) * width)
    if value > 0 and filled == 0:
        filled = 1
    return "█" * filled + "░" * (width - filled)


def cache_tag(result: SourceResult) -> str:
    """Return Rich markup annotating a cached or stale source result."""
    if result.stale:
        age = format_age(result.cache_age_seconds)
        suffix = f" · {age}" if age else ""
        return f"  [bold {C_ORANGE}](stale cache{suffix})[/]"
    if result.cached:
        age = format_age(result.cache_age_seconds)
        suffix = f" · {age}" if age else ""
        return f"  [{C_MUTED}](cached{suffix})[/]"
    return ""


def section_header(title: str, subtitle: str = "") -> Text:
    text = Text.assemble(("▸ ", C_CYAN), (title.upper(), f"bold {C_BRIGHT}"))
    if subtitle:
        text.append("  " + subtitle, style=C_MUTED)
    return text


def format_timestamp(value: str, pattern: str = "%Y-%m-%d %H:%M UTC") -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.strftime(pattern)
    except (ValueError, AttributeError):
        return value


def format_ttl(seconds: int) -> str:
    if seconds <= 0:
        return "0s"
    if seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def format_seconds(duration_ms: int | None) -> str:
    if duration_ms is None:
        return ""
    if duration_ms < 1000:
        return f"{duration_ms}ms"
    return f"{duration_ms / 1000:.1f}s"
