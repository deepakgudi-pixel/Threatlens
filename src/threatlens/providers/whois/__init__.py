"""WHOIS / RDAP provider package.

The package separates the raw port-43 socket client (``port43``), record
parsers (``parsers``), the RDAP fallback (``rdap``), and the provider
orchestration (``provider``).
"""

from .provider import WhoisProvider

__all__ = ["WhoisProvider"]
