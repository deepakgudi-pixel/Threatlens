"""Append-only local investigation history (JSON Lines)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from ..core.models import Report


class HistoryStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def append(self, report: Report) -> bool:
        """Append a compact summary. Returns False instead of raising on IO errors."""
        record = report.history_record()
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
                    handle.write("\n")
            return True
        except (OSError, TypeError, ValueError):
            return False

    def recent(self, limit: int = 15) -> list[dict[str, Any]]:
        if limit <= 0 or not self.path.is_file():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        records: list[dict[str, Any]] = []
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                records.append(item)
            if len(records) >= limit:
                break
        return records
