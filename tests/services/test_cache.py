"""SQLite response cache tests."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager

from threatlens.core.models import SourceResult
from threatlens.services.cache import Cache


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@contextmanager
def _connect(path):
    conn = sqlite3.connect(path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def make_result(**overrides) -> SourceResult:
    values = {
        "source": "virustotal",
        "name": "VirusTotal",
        "category": "threat",
        "status": "ok",
        "weight": 0.4,
        "score": 42.5,
        "summary": "4/94 engines flagged it.",
        "facts": [{"label": "Engine verdicts", "value": "4 malicious"}],
        "note": "",
        "link": "https://www.virustotal.com/gui/ip-address/8.8.8.8",
        "fetched_at": "2026-12-29T12:00:00Z",
        "duration_ms": 321,
    }
    values.update(overrides)
    return SourceResult(**values)


def test_put_and_get_roundtrip_with_ttl_boundary(tmp_path):
    clock = FakeClock()
    cache = Cache(tmp_path / "cache.sqlite3", clock=clock)
    try:
        assert cache.available is True
        assert cache.error is None
        original = make_result()
        cache.put("virustotal", "ip", "8.8.8.8", original)

        entry = cache.get("virustotal", "ip", "8.8.8.8", 900)
        assert entry is not None
        assert entry.fresh is True
        assert entry.age_seconds == 0.0
        assert entry.stored_at == 1_000_000.0
        stored = entry.result
        assert stored.source == "virustotal"
        assert stored.name == "VirusTotal"
        assert stored.category == "threat"
        assert stored.status == "ok"
        assert stored.weight == 0.4
        assert stored.score == 42.5
        assert stored.summary == "4/94 engines flagged it."
        assert stored.facts == [{"label": "Engine verdicts", "value": "4 malicious"}]
        assert stored.link == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
        assert stored.fetched_at == "2026-12-29T12:00:00Z"
        assert stored.duration_ms == 321
        assert stored.cached is False
        assert stored.stale is False
        assert stored.cache_age_seconds is None

        # Exactly at the TTL boundary the entry is still fresh.
        clock.advance(900)
        entry = cache.get("virustotal", "ip", "8.8.8.8", 900)
        assert entry is not None
        assert entry.fresh is True
        assert entry.age_seconds == 900.0

        # One second later it is stale but still readable for stale fallback.
        clock.advance(1)
        entry = cache.get("virustotal", "ip", "8.8.8.8", 900)
        assert entry is not None
        assert entry.fresh is False
        assert entry.age_seconds == 901.0
        assert cache.get("virustotal", "ip", "8.8.8.8", 901).fresh is True

        # Keys include source, kind and target.
        assert cache.get("abuseipdb", "ip", "8.8.8.8", 900) is None
        assert cache.get("virustotal", "domain", "8.8.8.8", 900) is None
        assert cache.get("virustotal", "ip", "1.1.1.1", 900) is None
    finally:
        cache.close()


def test_put_strips_transient_flags_and_overwrites(tmp_path):
    clock = FakeClock()
    cache = Cache(tmp_path / "cache.sqlite3", clock=clock)
    try:
        flagged = make_result(
            source="otx",
            name="AlienVault OTX",
            score=55.0,
            cached=True,
            stale=True,
            cache_age_seconds=777.0,
        )
        cache.put("otx", "domain", "example.com", flagged)
        entry = cache.get("otx", "domain", "example.com", 3600)
        assert entry is not None
        assert entry.result.cached is False
        assert entry.result.stale is False
        assert entry.result.cache_age_seconds is None
        assert entry.result.score == 55.0

        clock.advance(120)
        updated = make_result(source="otx", name="AlienVault OTX", score=10.0, summary="new")
        cache.put("otx", "domain", "example.com", updated)
        entry = cache.get("otx", "domain", "example.com", 3600)
        assert entry is not None
        assert entry.age_seconds == 0.0
        assert entry.result.score == 10.0
        assert entry.result.summary == "new"
        assert clock.now - entry.stored_at == 0.0

        # The cache still holds a single row for that key.
        with _connect(cache.path) as conn:
            count = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        assert count == 1
    finally:
        cache.close()


def test_clear_removes_entries_and_persists_across_reopen(tmp_path):
    path = tmp_path / "nested" / "cache.sqlite3"
    clock = FakeClock()
    cache = Cache(path, clock=clock)
    cache.put("virustotal", "ip", "8.8.8.8", make_result())
    cache.put("otx", "ip", "8.8.8.8", make_result(source="otx", name="AlienVault OTX"))
    cache.close()

    reopened = Cache(path, clock=clock)
    try:
        entry = reopened.get("virustotal", "ip", "8.8.8.8", 900)
        assert entry is not None and entry.result.score == 42.5
        assert reopened.clear() == 2
        assert reopened.get("virustotal", "ip", "8.8.8.8", 900) is None
        assert reopened.get("otx", "ip", "8.8.8.8", 3600) is None
        assert reopened.clear() == 0
    finally:
        reopened.close()


def test_disabled_cache_is_inert(tmp_path):
    path = tmp_path / "cache.sqlite3"
    cache = Cache(path, enabled=False)
    assert cache.available is False
    assert cache.error is None
    cache.put("virustotal", "ip", "8.8.8.8", make_result())
    assert cache.get("virustotal", "ip", "8.8.8.8", 900) is None
    assert cache.clear() == 0
    cache.close()
    cache.close()  # idempotent
    assert not path.exists()


def test_unavailable_cache_when_path_cannot_be_opened(tmp_path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("file")
    under_file = Cache(blocker / "cache.sqlite3")
    try:
        assert under_file.available is False
        assert under_file.error
        under_file.put("virustotal", "ip", "8.8.8.8", make_result())
        assert under_file.get("virustotal", "ip", "8.8.8.8", 900) is None
        assert under_file.clear() == 0
    finally:
        under_file.close()

    # Pointing the database path at a directory also fails gracefully.
    as_dir = Cache(tmp_path)
    try:
        assert as_dir.available is False
        assert as_dir.error
    finally:
        as_dir.close()


def test_corrupt_cache_rows_are_ignored(tmp_path):
    cache = Cache(tmp_path / "cache.sqlite3")
    try:
        cache.put("virustotal", "ip", "8.8.8.8", make_result())
        cache.put("otx", "ip", "8.8.8.8", make_result(source="otx", name="AlienVault OTX"))

        with _connect(cache.path) as conn:
            conn.execute(
                "UPDATE cache SET payload = ? WHERE source = ?",
                ("not valid json", "virustotal"),
            )
            conn.execute(
                "UPDATE cache SET payload = ? WHERE source = ?",
                ("[1, 2, 3]", "otx"),
            )
            conn.execute(
                "INSERT INTO cache (source, kind, target, payload, stored_at) VALUES (?, ?, ?, ?, ?)",
                ("whois", "ip", "8.8.8.8", '{"source": "whois", "score": "nan"}', 1.0),
            )
        assert cache.get("virustotal", "ip", "8.8.8.8", 900) is None
        assert cache.get("otx", "ip", "8.8.8.8", 900) is None
        # Unknown source fields fall back cleanly; non-numeric score is ignored.
        entry = cache.get("whois", "ip", "8.8.8.8", 900)
        assert entry is not None
        assert entry.result.score is None
        assert entry.result.status == "error"
    finally:
        cache.close()


def test_cache_handles_not_found_and_context_results(tmp_path):
    cache = Cache(tmp_path / "cache.sqlite3")
    try:
        missing = SourceResult(
            source="greynoise",
            name="GreyNoise",
            category="threat",
            status="not_found",
            weight=0.15,
            note="Not observed.",
            fetched_at="2026-12-29T12:00:00Z",
        )
        cache.put("greynoise", "ip", "203.0.113.9", missing)
        entry = cache.get("greynoise", "ip", "203.0.113.9", 3600)
        assert entry is not None and entry.result.status == "not_found"
        assert entry.result.score is None
    finally:
        cache.close()
