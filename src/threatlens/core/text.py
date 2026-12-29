"""Small, dependency-free text normalisation helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any


def squash(value: Any, limit: int = 240) -> str:
    """Collapse whitespace, drop control characters, and trim long text."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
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
        text = squash(value, 320)
        if not text or text in {"-", "—", "None", "null"}:
            continue
        facts.append({"label": str(label), "value": text})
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
