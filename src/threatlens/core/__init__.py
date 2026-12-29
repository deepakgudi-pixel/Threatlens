"""Domain core: models, indicator parsing, and consensus scoring.

This package is intentionally free of I/O, HTTP, persistence, and rendering
dependencies so it can be tested and reasoned about in isolation.
"""

from .consensus import WEIGHTS, compute_consensus
from .models import (
    CATEGORY_CONTEXT,
    CATEGORY_THREAT,
    FAILED_STATUSES,
    STATUS_AUTH_ERROR,
    STATUS_ERROR,
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_RATE_LIMITED,
    Consensus,
    Report,
    SourceResult,
    Target,
)
from .targeting import TargetError, parse_target

__all__ = [
    "CATEGORY_CONTEXT",
    "CATEGORY_THREAT",
    "FAILED_STATUSES",
    "STATUS_AUTH_ERROR",
    "STATUS_ERROR",
    "STATUS_NOT_APPLICABLE",
    "STATUS_NOT_CONFIGURED",
    "STATUS_NOT_FOUND",
    "STATUS_OK",
    "STATUS_RATE_LIMITED",
    "WEIGHTS",
    "Consensus",
    "Report",
    "SourceResult",
    "Target",
    "TargetError",
    "compute_consensus",
    "parse_target",
]
