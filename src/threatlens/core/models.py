"""Data structures used by providers, scoring, caching, and rendering."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


def _optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


CATEGORY_THREAT = "threat"
CATEGORY_CONTEXT = "context"

STATUS_OK = "ok"
STATUS_NOT_CONFIGURED = "not_configured"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_NOT_FOUND = "not_found"
STATUS_RATE_LIMITED = "rate_limited"
STATUS_AUTH_ERROR = "auth_error"
STATUS_ERROR = "error"

FAILED_STATUSES = frozenset({STATUS_ERROR, STATUS_RATE_LIMITED, STATUS_AUTH_ERROR})


@dataclass(frozen=True)
class Target:
    """A normalised IP address or domain name."""

    input: str
    value: str
    kind: str  # "ip" | "domain"
    ip_version: int | None = None

    @property
    def is_ip(self) -> bool:
        return self.kind == "ip"

    @property
    def is_domain(self) -> bool:
        return self.kind == "domain"

    @property
    def label(self) -> str:
        if self.kind == "ip":
            return "IPv4 address" if self.ip_version == 4 else "IPv6 address"
        return "Domain"

    def to_dict(self) -> dict[str, Any]:
        return {
            "input": self.input,
            "value": self.value,
            "type": self.kind,
            "ip_version": self.ip_version,
        }


@dataclass
class SourceResult:
    """The outcome of one intelligence source for one target."""

    source: str
    name: str
    category: str
    status: str
    weight: float = 0.0
    score: float | None = None
    summary: str = ""
    facts: list[dict[str, str]] = field(default_factory=list)
    note: str = ""
    link: str | None = None
    cached: bool = False
    stale: bool = False
    cache_age_seconds: float | None = None
    fetched_at: str | None = None
    duration_ms: int | None = None

    @property
    def has_vote(self) -> bool:
        return (
            self.category == CATEGORY_THREAT and self.status == STATUS_OK and self.score is not None
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "name": self.name,
            "category": self.category,
            "status": self.status,
            "weight": self.weight,
            "score": self.score,
            "summary": self.summary,
            "facts": [dict(fact) for fact in self.facts],
            "note": self.note,
            "link": self.link,
            "cached": self.cached,
            "stale": self.stale,
            "cache_age_seconds": (
                round(self.cache_age_seconds, 1) if self.cache_age_seconds is not None else None
            ),
            "fetched_at": self.fetched_at,
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceResult:
        raw_facts = data.get("facts") or []
        facts: list[dict[str, str]] = []
        if isinstance(raw_facts, list):
            for fact in raw_facts:
                if isinstance(fact, dict) and "label" in fact and "value" in fact:
                    facts.append({"label": str(fact["label"]), "value": str(fact["value"])})
        raw_duration = data.get("duration_ms")
        try:
            duration_ms = int(raw_duration) if raw_duration is not None else None
        except (TypeError, ValueError, OverflowError):
            duration_ms = None
        return cls(
            source=str(data.get("source", "")),
            name=str(data.get("name", "")),
            category=str(data.get("category", CATEGORY_CONTEXT)),
            status=str(data.get("status", STATUS_ERROR)),
            weight=_optional_float(data.get("weight")) or 0.0,
            score=_optional_float(data.get("score")),
            summary=str(data.get("summary") or ""),
            facts=facts,
            note=str(data.get("note") or ""),
            link=str(data["link"]) if data.get("link") else None,
            cached=bool(data.get("cached", False)),
            stale=bool(data.get("stale", False)),
            cache_age_seconds=_optional_float(data.get("cache_age_seconds")),
            fetched_at=str(data["fetched_at"]) if data.get("fetched_at") else None,
            duration_ms=duration_ms,
        )


@dataclass
class Consensus:
    """Weighted community consensus derived from threat-feed votes."""

    score: int | None
    verdict: str
    level: str  # high | elevated | low | minimal | unknown
    confidence: str  # High | Medium | Low | None
    coverage: float
    votes: int
    applicable_sources: int
    explanation: str
    breakdown: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "level": self.level,
            "confidence": self.confidence,
            "coverage": round(self.coverage, 4),
            "votes": self.votes,
            "applicable_sources": self.applicable_sources,
            "explanation": self.explanation,
            "breakdown": [dict(item) for item in self.breakdown],
        }


@dataclass
class Report:
    """Complete enrichment result for one target."""

    target: Target
    generated_at: str
    elapsed_ms: int
    consensus: Consensus
    sources: list[SourceResult]
    cache_enabled: bool = True
    schema_version: int = 1

    @property
    def threat_sources(self) -> list[SourceResult]:
        return [s for s in self.sources if s.category == CATEGORY_THREAT]

    @property
    def context_sources(self) -> list[SourceResult]:
        return [s for s in self.sources if s.category == CATEGORY_CONTEXT]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "elapsed_ms": self.elapsed_ms,
            "cache_enabled": self.cache_enabled,
            "target": self.target.to_dict(),
            "consensus": self.consensus.to_dict(),
            "sources": [source.to_dict() for source in self.sources],
        }

    def history_record(self) -> dict[str, Any]:
        return {
            "timestamp": self.generated_at,
            "ioc": self.target.value,
            "type": self.target.kind,
            "ip_version": self.target.ip_version,
            "score": self.consensus.score,
            "verdict": self.consensus.verdict,
            "level": self.consensus.level,
            "confidence": self.consensus.confidence,
            "coverage": round(self.consensus.coverage, 4),
            "votes": self.consensus.votes,
            "applicable_sources": self.consensus.applicable_sources,
        }
