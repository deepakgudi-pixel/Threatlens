"""Numeric parsing and clamping helpers."""

from __future__ import annotations

import math
from typing import Any


def safe_int(value: Any, default: int = 0) -> int:
    """Coerce a loosely-typed API value to ``int``, returning ``default`` on failure."""
    if isinstance(value, bool):
        return int(value)
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default
    return number


def safe_float(value: Any) -> float | None:
    """Coerce a loosely-typed API value to a finite ``float``, or ``None``."""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number):
        return None
    return number


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))
