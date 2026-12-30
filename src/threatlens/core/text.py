"""Small, dependency-free text normalisation helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

# Strip terminal escape sequences before removing remaining C0/C1 controls so
# hostile provider text cannot inject ANSI styling, OSC hyperlinks, or bells.
_ESCAPE_SEQ_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC (7-bit)
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"  # OSC (8-bit)
    r"|\x1b[P^_X][^\x1b]*\x1b\\"  # DCS / PM / APC / SOS (7-bit)
    r"|[\x90\x98\x9e\x9f][^\x9c]*\x9c"  # DCS / SOS / PM / APC (8-bit)
    r"|\x1b\[[0-?]*[ -/]*[@-~]"  # CSI (7-bit)
    r"|\x9b[0-?]*[ -/]*[@-~]"  # CSI (8-bit)
    r"|\x1b[@-Z\\-_]"  # 2-byte ESC sequences
    r"|\x1b"  # stray/unterminated ESC
)
# Leave \t, \n, \x0b, \x0c, and \r for whitespace collapsing below so no control
# chars survive and words separated by vertical whitespace do not merge.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f]")


def squash(value: Any, limit: int = 240) -> str:
    """Collapse whitespace, drop control characters, and trim long text."""
    raw = str(value or "")
    cleaned = _CONTROL_CHARS_RE.sub("", _ESCAPE_SEQ_RE.sub("", raw))
    text = re.sub(r"\s+", " ", cleaned).strip()
    if len(text) > limit:
        return text[: max(0, limit - 1)].rstrip() + "…"
    return text


def truncate(value: Any, limit: int) -> str:
    text = squash(value, limit + 1)
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def clean_facts(items: Iterable[Any]) -> list[dict[str, str]]:
    """Drop empty facts and normalise values to short single-line strings.

    Accepts ``(label, value)`` pairs and already-built ``{"label", "value"}``
    dicts, so applying it more than once is harmless.
    """
    facts: list[dict[str, str]] = []
    for item in items:
        if isinstance(item, dict):
            label, value = item.get("label"), item.get("value")
        else:
            try:
                label, value = item
            except (TypeError, ValueError):
                continue
        if value is None or label is None:
            continue
        clean_label = squash(label, 80)
        text = squash(value, 320)
        if not clean_label or not text or text in {"-", "—", "None", "null"}:
            continue
        facts.append({"label": clean_label, "value": text})
    return facts


def dedupe(values: Iterable[Any], *, lowercase: bool = False) -> list[str]:
    """Return non-empty string values in first-seen order without duplicates."""
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        key = text.lower() if lowercase else text
        if key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result
