"""Colour palette and Rich style mappings for the terminal UI."""

from __future__ import annotations

from ..core.models import (
    STATUS_AUTH_ERROR,
    STATUS_ERROR,
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_RATE_LIMITED,
)

C_CYAN = "#22d3ee"
C_BLUE = "#60a5fa"
C_VIOLET = "#a78bfa"
C_GREEN = "#4ade80"
C_YELLOW = "#facc15"
C_ORANGE = "#fb923c"
C_RED = "#f87171"
C_TEXT = "#e2e8f0"
C_BRIGHT = "#f8fafc"
C_MUTED = "#94a3b8"
C_BORDER = "#334155"

LEVEL_STYLES = {
    "high": f"bold {C_RED}",
    "elevated": f"bold {C_ORANGE}",
    "low": f"bold {C_YELLOW}",
    "minimal": f"bold {C_GREEN}",
    "unknown": f"bold {C_MUTED}",
}
LEVEL_COLORS = {
    "high": C_RED,
    "elevated": C_ORANGE,
    "low": C_YELLOW,
    "minimal": C_GREEN,
    "unknown": C_MUTED,
}
CONF_STYLES = {
    "High": f"bold {C_GREEN}",
    "Medium": f"bold {C_YELLOW}",
    "Low": f"bold {C_ORANGE}",
    "None": f"bold {C_MUTED}",
}
STATUS_LABELS = {
    STATUS_OK: ("OK", C_GREEN),
    STATUS_NOT_CONFIGURED: ("NO KEY", C_YELLOW),
    STATUS_NOT_APPLICABLE: ("N/A", C_MUTED),
    STATUS_NOT_FOUND: ("NO RECORD", C_MUTED),
    STATUS_RATE_LIMITED: ("LIMITED", C_ORANGE),
    STATUS_AUTH_ERROR: ("AUTH FAIL", C_RED),
    STATUS_ERROR: ("ERROR", C_RED),
}
STATUS_NOTE_STYLES = {
    STATUS_NOT_CONFIGURED: C_YELLOW,
    STATUS_NOT_FOUND: C_MUTED,
    STATUS_RATE_LIMITED: C_ORANGE,
    STATUS_AUTH_ERROR: C_RED,
    STATUS_ERROR: C_RED,
}
