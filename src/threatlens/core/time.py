"""UTC timestamp and age-formatting helpers."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .numbers import safe_float
from .text import truncate


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    """Return the current UTC time as an ISO-8601 ``...Z`` string."""
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def iso_to_date(value: Any) -> str:
    """Return a ``YYYY-MM-DD`` date from common API date formats."""
    if value is None or value == "":
        return ""
    text = str(value).strip()
    if not text:
        return ""
    match = re.search(r"\d{4}-\d{2}-\d{2}", text)
    if match:
        return match.group(0)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.strftime("%Y-%m-%d")
    except ValueError:
        return truncate(text, 24)


def epoch_to_date(value: Any) -> str:
    number = safe_float(value)
    if number is None or number <= 0:
        return ""
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def format_age(seconds: float | None) -> str:
    """Render a cache age such as ``just now``, ``12m ago`` or ``3d ago``."""
    if seconds is None:
        return ""
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)}m ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"
