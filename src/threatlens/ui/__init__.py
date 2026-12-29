"""Rich terminal presentation layer for ThreatLens.

Public renderers are re-exported here so callers (CLI, tests) can keep using
``threatlens.ui.render_report`` and friends while the implementation stays
split by concern: theme, formatting, progress, report, and screens.
"""

from ..core.models import Report, SourceResult, Target
from .formatting import cache_tag as _cache_tag  # noqa: F401
from .formatting import format_seconds as _format_seconds  # noqa: F401
from .formatting import format_timestamp as _format_timestamp  # noqa: F401
from .formatting import format_ttl as _format_ttl  # noqa: F401
from .formatting import make_bar as _make_bar  # noqa: F401
from .formatting import section_header as _section_header  # noqa: F401
from .formatting import signal_color as _signal_color  # noqa: F401
from .progress import execute_scan, progress_panel
from .report import render_report
from .screens import (
    print_banner,
    render_config,
    render_history,
    render_interactive_help,
    render_interactive_home,
    render_sources,
)
from .theme import (
    C_BLUE,
    C_BORDER,
    C_BRIGHT,
    C_CYAN,
    C_GREEN,
    C_MUTED,
    C_ORANGE,
    C_RED,
    C_TEXT,
    C_VIOLET,
    C_YELLOW,
    CONF_STYLES,
    LEVEL_COLORS,
    LEVEL_STYLES,
    STATUS_LABELS,
    STATUS_NOTE_STYLES,
)

__all__ = [
    "CONF_STYLES",
    "C_BLUE",
    "C_BORDER",
    "C_BRIGHT",
    "C_CYAN",
    "C_GREEN",
    "C_MUTED",
    "C_ORANGE",
    "C_RED",
    "C_TEXT",
    "C_VIOLET",
    "C_YELLOW",
    "LEVEL_COLORS",
    "LEVEL_STYLES",
    "STATUS_LABELS",
    "STATUS_NOTE_STYLES",
    "Report",
    "SourceResult",
    "Target",
    "execute_scan",
    "print_banner",
    "progress_panel",
    "render_config",
    "render_history",
    "render_interactive_help",
    "render_interactive_home",
    "render_report",
    "render_sources",
]
