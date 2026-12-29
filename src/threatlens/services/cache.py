"""SQLite response cache with per-provider TTL and stale-on-error support."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..core.models import SourceResult


@dataclass
class CacheEntry:
    result: SourceResult
    stored_at: float
    age_seconds: float
    fresh: bool


class Cache:
    """A small, local cache. Failures never break an investigation."""

    def __init__(
        self,
        path: Path,
        *,
        enabled: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self._clock = clock
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self.error: str | None = None
        if not enabled:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.path), timeout=2.0)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    source TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    stored_at REAL NOT NULL,
                    PRIMARY KEY (source, kind, target)
                )
                """
            )
            conn.commit()
            self._conn = conn
        except (OSError, sqlite3.Error) as exc:
            self.error = str(exc)
            self._conn = None

    @property
    def available(self) -> bool:
        return self.enabled and self._conn is not None

    def get(
        self,
        source: str,
        kind: str,
        target: str,
        ttl_seconds: int,
    ) -> CacheEntry | None:
        if not self.available or self._conn is None:
            return None
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT payload, stored_at FROM cache WHERE source = ? AND kind = ? AND target = ?",
                    (source, kind, target),
                ).fetchone()
        except sqlite3.Error as exc:
            self.error = str(exc)
            return None
        if not row:
            return None
        try:
            data = json.loads(row[0])
            if not isinstance(data, dict):
                return None
            result = SourceResult.from_dict(data)
            stored_at = float(row[1])
        except (TypeError, ValueError, KeyError, AttributeError):
            return None
        age = max(0.0, self._clock() - stored_at)
        fresh = age <= max(0, int(ttl_seconds))
        return CacheEntry(result=result, stored_at=stored_at, age_seconds=age, fresh=fresh)

    def put(
        self,
        source: str,
        kind: str,
        target: str,
        result: SourceResult,
    ) -> None:
        if not self.available or self._conn is None:
            return
        clean = SourceResult.from_dict(result.to_dict())
        clean.cached = False
        clean.stale = False
        clean.cache_age_seconds = None
        try:
            payload = json.dumps(clean.to_dict(), ensure_ascii=False, separators=(",", ":"))
            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO cache (source, kind, target, payload, stored_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(source, kind, target) DO UPDATE SET
                        payload = excluded.payload,
                        stored_at = excluded.stored_at
                    """,
                    (source, kind, target, payload, self._clock()),
                )
                self._conn.commit()
        except (sqlite3.Error, TypeError, ValueError) as exc:
            self.error = str(exc)

    def clear(self) -> int:
        """Delete every cached entry. Returns the number removed."""
        if not self.available or self._conn is None:
            return 0
        try:
            with self._lock:
                cursor = self._conn.execute("DELETE FROM cache")
                self._conn.commit()
                return int(cursor.rowcount or 0)
        except sqlite3.Error as exc:
            self.error = str(exc)
            return 0

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None
