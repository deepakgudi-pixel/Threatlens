import pytest

from threatlens.core.consensus import compute_consensus
from threatlens.core.models import (
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_CONFIGURED,
    STATUS_OK,
)


def _all_ip(factory, **scores):
    results = []
    for source in ("virustotal", "abuseipdb", "otx", "greynoise"):
        results.append(factory(source, score=scores.get(source, 0.0), summary="x"))
    return results


def test_no_votes_is_unknown_not_clean(result_factory):
    results = [
        result_factory("virustotal", status=STATUS_NOT_CONFIGURED, note="no key"),
        result_factory("abuseipdb", status=STATUS_NOT_CONFIGURED, note="no key"),
        result_factory("otx", status="not_found", note="no record"),
        result_factory("greynoise", status="not_found", note="not observed"),
    ]
    consensus = compute_consensus(results)
    assert consensus.score is None
    assert consensus.level == "unknown"
    assert consensus.verdict == "Insufficient data"
    assert consensus.confidence == "None"
    assert consensus.coverage == 0.0
    assert consensus.votes == 0
    assert consensus.applicable_sources == 4
    assert "not treated as clean" in consensus.explanation
    assert all(item["available"] is False for item in consensus.breakdown)
    assert all(item["contribution"] is None for item in consensus.breakdown)


def test_all_feeds_available_ip_weighted_score(result_factory):
    results = _all_ip(result_factory, virustotal=50, abuseipdb=100, otx=39.3, greynoise=0)
    consensus = compute_consensus(results)
    # 0.40*50 + 0.30*100 + 0.15*39.3 + 0.15*0 = 55.895 -> 56
    assert consensus.score == 56
    assert consensus.level == "elevated"
    assert consensus.verdict == "Elevated risk"
    assert consensus.confidence == "High"
    assert consensus.coverage == pytest.approx(1.0)
    assert consensus.votes == 4
    assert consensus.applicable_sources == 4
    assert {item["source"]: item["weight"] for item in consensus.breakdown} == pytest.approx(
        {"virustotal": 0.4, "abuseipdb": 0.3, "otx": 0.15, "greynoise": 0.15}
    )
    assert sum(item["contribution"] for item in consensus.breakdown) == pytest.approx(55.9, abs=0.1)


def test_domain_excludes_ip_only_feeds_from_denominator(result_factory):
    results = [
        result_factory("virustotal", score=50.0),
        result_factory("abuseipdb", status=STATUS_NOT_APPLICABLE),
        result_factory("otx", score=25.0),
        result_factory("greynoise", status=STATUS_NOT_APPLICABLE),
    ]
    consensus = compute_consensus(results)
    # (0.40*50 + 0.15*25) / 0.55 = 43.18 -> 43
    assert consensus.score == 43
    assert consensus.applicable_sources == 2
    assert consensus.votes == 2
    assert consensus.coverage == pytest.approx(1.0)
    assert consensus.confidence == "High"
    breakdown = {item["source"]: item for item in consensus.breakdown}
    assert set(breakdown) == {"virustotal", "otx"}
    assert breakdown["virustotal"]["weight"] == pytest.approx(0.4 / 0.55, abs=1e-4)
    assert breakdown["otx"]["weight"] == pytest.approx(0.15 / 0.55, abs=1e-4)
    assert sum(item["weight"] for item in breakdown.values()) == pytest.approx(1.0)


def test_missing_feeds_renormalise_and_lower_confidence(result_factory):
    results = [
        result_factory("virustotal", status=STATUS_NOT_CONFIGURED, note="missing"),
        result_factory("abuseipdb", status=STATUS_NOT_CONFIGURED, note="missing"),
        result_factory("otx", score=39.3),
        result_factory("greynoise", score=0.0),
    ]
    consensus = compute_consensus(results)
    # (0.15*39.3 + 0.15*0) / 0.30 = 19.65 -> 20
    assert consensus.score == 20
    assert consensus.level == "low"
    assert consensus.coverage == pytest.approx(0.30)
    assert consensus.confidence == "Low"
    assert consensus.votes == 2
    assert "2 of 4" in consensus.explanation
    breakdown = {item["source"]: item for item in consensus.breakdown}
    assert breakdown["virustotal"]["available"] is False
    assert breakdown["virustotal"]["weight"] == pytest.approx(0.4)
    assert breakdown["abuseipdb"]["weight"] == pytest.approx(0.3)
    assert breakdown["otx"]["weight"] == pytest.approx(0.15)
    assert breakdown["otx"]["contribution"] == pytest.approx(19.65, abs=0.05)
    assert "Confidence is low" in consensus.explanation


@pytest.mark.parametrize(
    ("available", "expected_confidence"),
    [
        (["virustotal", "abuseipdb", "otx"], "High"),  # 85%
        (["virustotal", "abuseipdb", "greynoise"], "High"),  # 85%
        (["virustotal", "abuseipdb"], "Medium"),  # 70%
        (["abuseipdb", "otx", "greynoise"], "Medium"),  # 60%
        (["virustotal", "otx"], "Medium"),  # 55%
        (["virustotal"], "Low"),  # 40%
        (["otx"], "Low"),  # 15%
    ],
)
def test_ip_confidence_tracks_weight_coverage(result_factory, available, expected_confidence):
    results = []
    for source in ("virustotal", "abuseipdb", "otx", "greynoise"):
        if source in available:
            results.append(result_factory(source, score=50.0))
        else:
            results.append(result_factory(source, status=STATUS_NOT_CONFIGURED))
    consensus = compute_consensus(results)
    assert consensus.confidence == expected_confidence


@pytest.mark.parametrize(
    ("available", "expected_confidence", "expected_coverage"),
    [
        (["virustotal", "otx"], "High", 1.0),
        (["virustotal"], "Medium", 0.4 / 0.55),
        (["otx"], "Low", 0.15 / 0.55),
    ],
)
def test_domain_confidence_tracks_weight_coverage(
    result_factory, available, expected_confidence, expected_coverage
):
    results = [
        result_factory(
            "virustotal",
            score=50.0 if "virustotal" in available else None,
            status=STATUS_OK if "virustotal" in available else STATUS_NOT_CONFIGURED,
        ),
        result_factory("abuseipdb", status=STATUS_NOT_APPLICABLE),
        result_factory(
            "otx",
            score=50.0 if "otx" in available else None,
            status=STATUS_OK if "otx" in available else "not_found",
        ),
        result_factory("greynoise", status=STATUS_NOT_APPLICABLE),
    ]
    consensus = compute_consensus(results)
    assert consensus.confidence == expected_confidence
    assert consensus.coverage == pytest.approx(expected_coverage, abs=1e-4)


@pytest.mark.parametrize(
    ("value", "expected_level", "expected_verdict"),
    [
        (100.0, "high", "High risk"),
        (70.0, "high", "High risk"),
        (69.0, "elevated", "Elevated risk"),
        (35.0, "elevated", "Elevated risk"),
        (34.0, "low", "Low risk"),
        (12.0, "low", "Low risk"),
        (11.0, "minimal", "Minimal risk"),
        (0.0, "minimal", "Minimal risk"),
    ],
)
def test_verdict_thresholds(result_factory, value, expected_level, expected_verdict):
    results = _all_ip(result_factory, virustotal=value, abuseipdb=value, otx=value, greynoise=value)
    consensus = compute_consensus(results)
    assert consensus.score == round(value)
    assert consensus.level == expected_level
    assert consensus.verdict == expected_verdict


def test_rounding_boundary_695_is_high(result_factory):
    results = _all_ip(result_factory, virustotal=69.5, abuseipdb=69.5, otx=69.5, greynoise=69.5)
    consensus = compute_consensus(results)
    assert consensus.score == 70
    assert consensus.level == "high"


def test_scores_clamped_and_invalid_ignored(result_factory):
    results = [
        result_factory("virustotal", score=150.0),
        result_factory("abuseipdb", score=-20.0),
        result_factory("otx", score=float("nan")),
        result_factory("greynoise", score=None),
    ]
    consensus = compute_consensus(results)
    # VT clamped to 100 (0.40), Abuse clamped to 0 (0.30) -> 40/70 = 57.1 -> 57
    assert consensus.score == 57
    assert consensus.votes == 2
    assert consensus.coverage == pytest.approx(0.70)
    breakdown = {item["source"]: item for item in consensus.breakdown}
    assert breakdown["virustotal"]["signal"] == 100.0
    assert breakdown["abuseipdb"]["signal"] == 0.0
    assert breakdown["otx"]["available"] is False
    assert breakdown["greynoise"]["available"] is False


def test_context_sources_never_affect_consensus(result_factory):
    base = _all_ip(result_factory, virustotal=10, abuseipdb=10, otx=10, greynoise=10)
    extra = [
        *base,
        result_factory("ipinfo", status=STATUS_OK, weight=0.0, summary="ctx"),
        result_factory("whois", status=STATUS_OK, weight=0.0, summary="ctx"),
    ]
    without = compute_consensus(base)
    with_context = compute_consensus(extra)
    assert with_context.score == without.score == 10
    assert with_context.level == "minimal"
    assert with_context.applicable_sources == 4
    assert [item["source"] for item in with_context.breakdown] == [
        "virustotal",
        "abuseipdb",
        "otx",
        "greynoise",
    ]


def test_empty_result_list():
    consensus = compute_consensus([])
    assert consensus.score is None
    assert consensus.level == "unknown"
    assert consensus.coverage == 0.0
    assert consensus.applicable_sources == 0
