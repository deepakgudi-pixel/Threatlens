"""Transparent weighted consensus across community threat feeds.

Every threat feed's signal is normalised to 0-100 and given a fixed base
weight: VirusTotal 0.40, AbuseIPDB 0.30, AlienVault OTX 0.15, GreyNoise 0.15.
Weights are re-normalised over the feeds that actually returned a usable vote.
Missing feeds, key errors, IP-only sources skipped for domains, and empty
records never count as a clean vote — they reduce coverage and confidence.

Signal normalisation (0-100):
  * VirusTotal     min(100, (malicious + 0.5 * suspicious) / 8 * 100).
  * AbuseIPDB      AbuseIPDB confidence score (0-100).
  * AlienVault OTX 100 * (1 - exp(-pulses / 6)); whitelist or accepted
                   false-positive validations override the pulse count to 0.
  * GreyNoise      100 for malicious, 0 for benign; unobserved addresses
                   cast no vote.
"""

from __future__ import annotations

import math
from typing import Any

from .models import (
    CATEGORY_THREAT,
    STATUS_NOT_APPLICABLE,
    STATUS_OK,
    Consensus,
    SourceResult,
)
from .numbers import clamp

# Base weights. IP-only sources are not applicable to domains, so their weights
# are removed from the denominator for domain investigations.
WEIGHTS = {
    "virustotal": 0.40,
    "abuseipdb": 0.30,
    "otx": 0.15,
    "greynoise": 0.15,
}

VERDICTS = {
    "high": ("High risk", "Strong malicious consensus"),
    "elevated": ("Elevated risk", "Suspicious or mixed signals"),
    "low": ("Low risk", "Weak or isolated signals"),
    "minimal": ("Minimal risk", "No meaningful malicious signals"),
    "unknown": ("Insufficient data", "Not enough community threat data"),
}


def _valid_vote(result: SourceResult) -> bool:
    return (
        result.category == CATEGORY_THREAT
        and result.status == STATUS_OK
        and result.score is not None
        and math.isfinite(float(result.score))
    )


def compute_consensus(results: list[SourceResult]) -> Consensus:
    threat_results = [r for r in results if r.category == CATEGORY_THREAT]
    applicable = [r for r in threat_results if r.status != STATUS_NOT_APPLICABLE]
    votes = [r for r in applicable if _valid_vote(r)]

    applicable_weight = sum(max(0.0, r.weight) for r in applicable)
    available_weight = sum(max(0.0, r.weight) for r in votes)

    coverage = (available_weight / applicable_weight) if applicable_weight > 0 else 0.0
    coverage = clamp(coverage, 0.0, 1.0)

    breakdown: list[dict[str, Any]] = []
    for result in applicable:
        available = _valid_vote(result)
        normalised_weight = (
            max(0.0, result.weight) / applicable_weight if applicable_weight > 0 else 0.0
        )
        signal = clamp(float(result.score)) if available and result.score is not None else None
        contribution = None
        if available and available_weight > 0 and signal is not None:
            contribution = round((max(0.0, result.weight) / available_weight) * signal, 1)
        breakdown.append(
            {
                "source": result.source,
                "name": result.name,
                "status": result.status,
                "weight": round(normalised_weight, 4),
                "signal": round(signal, 1) if signal is not None else None,
                "contribution": contribution,
                "available": available,
            }
        )

    if not votes or available_weight <= 0:
        return Consensus(
            score=None,
            verdict=VERDICTS["unknown"][0],
            level="unknown",
            confidence="None",
            coverage=coverage,
            votes=0,
            applicable_sources=len(applicable),
            explanation=(
                "No threat feed returned a usable vote. Missing feeds are not treated as "
                "clean — configure API keys or retry before drawing a conclusion."
            ),
            breakdown=breakdown,
        )

    weighted_score = (
        sum(max(0.0, r.weight) * clamp(float(r.score)) for r in votes if r.score is not None)
        / available_weight
    )
    score = round(clamp(weighted_score))

    # Verdict thresholds are applied to the final 0-100 weighted score.
    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "elevated"
    elif score >= 12:
        level = "low"
    else:
        level = "minimal"

    if coverage >= 0.80 - 1e-9:
        confidence = "High"
    elif coverage >= 0.50 - 1e-9:
        confidence = "Medium"
    else:
        confidence = "Low"

    verdict, headline = VERDICTS[level]
    explanation = (
        f"{headline}: weighted score {score}/100 from {len(votes)} of "
        f"{len(applicable)} applicable threat feeds ({coverage:.0%} weight coverage)."
    )
    if confidence == "Low":
        explanation += " Confidence is low, so treat this as a lead rather than a conclusion."

    return Consensus(
        score=score,
        verdict=verdict,
        level=level,
        confidence=confidence,
        coverage=coverage,
        votes=len(votes),
        applicable_sources=len(applicable),
        explanation=explanation,
        breakdown=breakdown,
    )
