"""Tests for text normalisation and control/escape-sequence stripping."""

from __future__ import annotations

import pytest

from threatlens.core.text import clean_facts, dedupe, squash, truncate


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\x1b[31mred alert\x1b[0m", "red alert"),
        ("\x1b]8;;https://evil.example\x07click me\x1b]8;;\x07", "click me"),
        ("\x1b]8;;https://evil.example\x1b\\click me\x1b]8;;\x1b\\", "click me"),
        ("\x9b32mgreen\x9b0m", "green"),
        ("\x9d0;spoofed title\x07safe", "safe"),
        ("\x1bP1$r\x1b\\body", "body"),
        ("\x1b\x00\x07\x08\x0e\x1fhello\x7f\x80\x9fworld", "helloworld"),
        ("line1\r\n\tline2\x0bline3\x0cline4", "line1 line2 line3 line4"),
        ("café · 日本語", "café · 日本語"),
    ],
)
def test_squash_strips_terminal_escapes_and_control_chars(raw, expected):
    assert squash(raw) == expected


def test_squash_and_truncate_enforce_length_limits():
    assert squash("abcdefghij", limit=6) == "abcde…"
    assert truncate("abcdefghij", limit=6) == "abcde…"
    assert truncate("abc", limit=6) == "abc"


def test_clean_facts_sanitises_labels_and_values():
    facts = clean_facts(
        [
            ("\x1b[31mAlert\x1b[0m", "\x1b]8;;https://bad\x07bad\x1b\\value\x07"),
            ("\x1b[31m\x00", "ignored"),
            ("Empty", "   "),
            ("Dash", "—"),
            {"label": "Org", "value": "Acme\nCorp"},
            ("bad",),
        ]
    )
    assert facts == [
        {"label": "Alert", "value": "badvalue"},
        {"label": "Org", "value": "Acme Corp"},
    ]


def test_dedupe_preserves_order():
    assert dedupe(["A", " ", "a", "B", "A"], lowercase=True) == ["A", "B"]
