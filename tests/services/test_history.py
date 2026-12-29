"""JSONL investigation history tests."""

from __future__ import annotations

import json

from threatlens.services.history import HistoryStore

EXPECTED_KEYS = {
    "timestamp",
    "ioc",
    "type",
    "ip_version",
    "score",
    "verdict",
    "level",
    "confidence",
    "coverage",
    "votes",
    "applicable_sources",
}


def test_append_creates_parent_and_records_summary(tmp_path, sample_report, sample_domain_report):
    store = HistoryStore(tmp_path / "nested" / "history.jsonl")
    assert store.append(sample_report) is True
    assert store.append(sample_domain_report) is True
    assert store.path.is_file()

    lines = store.path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert set(first) == EXPECTED_KEYS
    assert first["ioc"] == "203.0.113.99"
    assert first["type"] == "ip"
    assert first["ip_version"] == 4
    assert first["score"] == sample_report.consensus.score
    assert first["verdict"] == sample_report.consensus.verdict
    assert first["level"] == sample_report.consensus.level
    assert first["confidence"] == sample_report.consensus.confidence
    assert first["votes"] == 4
    assert first["applicable_sources"] == 4
    assert first["coverage"] == 1.0
    assert first["timestamp"] == "2026-12-29T18:30:00Z"

    second = json.loads(lines[1])
    assert second["ioc"] == "example.com"
    assert second["type"] == "domain"
    assert second["ip_version"] is None

    # Summary records never contain full source payloads or facts.
    assert "sources" not in first
    assert "consensus" not in first


def test_recent_returns_newest_first_with_limit(tmp_path, sample_report, sample_domain_report):
    store = HistoryStore(tmp_path / "history.jsonl")
    assert store.recent() == []
    store.append(sample_report)
    store.append(sample_domain_report)

    assert [record["ioc"] for record in store.recent()] == ["example.com", "203.0.113.99"]
    assert [record["ioc"] for record in store.recent(1)] == ["example.com"]
    assert [record["ioc"] for record in store.recent(10)] == ["example.com", "203.0.113.99"]
    assert store.recent(0) == []
    assert store.recent(-3) == []


def test_recent_skips_blank_malformed_and_non_object_lines(tmp_path, sample_report):
    store = HistoryStore(tmp_path / "history.jsonl")
    store.path.write_text(
        "\n".join(
            [
                json.dumps(sample_report.history_record()),
                "",
                "not json at all",
                "[1, 2, 3]",
                '"a string"',
                "   ",
                json.dumps({"ioc": "second.example", "type": "domain"}),
                "{broken",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    records = store.recent(10)
    assert [record["ioc"] for record in records] == ["second.example", "203.0.113.99"]
    assert store.recent(1) == [{"ioc": "second.example", "type": "domain"}]


def test_missing_history_file_returns_empty(tmp_path):
    store = HistoryStore(tmp_path / "does" / "not" / "exist.jsonl")
    assert store.recent(5) == []


def test_append_failures_return_false_without_raising(tmp_path, sample_report):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    assert HistoryStore(blocker / "history.jsonl").append(sample_report) is False

    directory = tmp_path / "history-dir"
    directory.mkdir()
    store = HistoryStore(directory)
    assert store.append(sample_report) is False
    assert store.recent(5) == []
