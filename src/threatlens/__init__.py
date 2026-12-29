"""ThreatLens — terminal IOC enrichment with a transparent community consensus.

The public library surface is intentionally small: indicator parsing, the core
report model, and consensus scoring. The CLI and engine live in
``threatlens.cli`` and ``threatlens.services.engine`` respectively.
"""

from __future__ import annotations

from .core.consensus import compute_consensus
from .core.models import Consensus, Report, SourceResult, Target
from .core.targeting import TargetError, parse_target

__version__ = "0.1.0"

__all__ = [
    "Consensus",
    "Report",
    "SourceResult",
    "Target",
    "TargetError",
    "__version__",
    "compute_consensus",
    "parse_target",
]
