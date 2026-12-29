"""WHOIS / RDAP registration-context provider with an RDAP fallback."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from ...core.models import CATEGORY_CONTEXT, SourceResult, Target
from ..base import BaseProvider, ProviderError
from . import port43
from .parsers import NOT_FOUND_RE, domain_facts_and_summary, ip_facts_and_summary
from .rdap import fetch_rdap

_REGISTRAR_SERVER_RE = re.compile(
    r"^[ \t]*Registrar WHOIS Server:[ \t]*(\S+)",
    re.IGNORECASE | re.MULTILINE,
)


class WhoisProvider(BaseProvider):
    """Registration context via native port-43 WHOIS, then RDAP via rdap.org."""

    key = "whois"
    name = "WHOIS / RDAP"
    category = CATEGORY_CONTEXT
    weight = 0.0
    ttl_seconds = 24 * 60 * 60
    order = 60
    scope = "IP + domain"
    access = "Keyless (port 43 + RDAP fallback)"
    env_var = None

    def _whois_lookup(self, target: Target) -> tuple[str, list[tuple[str, Any]]]:
        timeout = min(4.0, max(1.5, self.settings.timeout * 0.35))
        iana_text = port43.query_whois(port43.IANA_WHOIS, target.value, timeout)
        referral = re.search(
            r"^[ \t]*refer:[ \t]*(\S+)",
            iana_text,
            re.IGNORECASE | re.MULTILINE,
        )
        if not referral:
            raise ProviderError("error", "WHOIS: IANA did not return a referral server.")
        registry = port43.host_from_value(referral.group(1))
        if not registry:
            raise ProviderError("error", "WHOIS: IANA returned an invalid referral server.")

        registry_text = port43.query_whois(registry, target.value, timeout)
        servers = [registry]
        registrar_text: str | None = None

        if target.is_domain:
            match = _REGISTRAR_SERVER_RE.search(registry_text)
            if match:
                candidate = port43.host_from_value(match.group(1))
                if candidate and candidate not in {registry, port43.IANA_WHOIS}:
                    try:
                        candidate_text = port43.query_whois(candidate, target.value, timeout)
                    except ProviderError:
                        candidate_text = ""
                    if candidate_text.strip() and not (
                        NOT_FOUND_RE.search(candidate_text) and len(candidate_text) < 200
                    ):
                        registrar_text = candidate_text
                        servers.insert(0, candidate)

        if target.is_domain:
            if registrar_text:
                return domain_facts_and_summary(registrar_text, registry_text, servers)
            return domain_facts_and_summary(registry_text, None, servers)
        return ip_facts_and_summary(registry_text, None, servers)

    async def _rdap_lookup(
        self, target: Target, client: httpx.AsyncClient
    ) -> tuple[str, list[tuple[str, Any]]]:
        return await fetch_rdap(target, client)

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        whois_error: ProviderError | None = None
        try:
            summary, facts = await asyncio.to_thread(self._whois_lookup, target)
            return self.make_result(summary=summary, facts=facts)
        except ProviderError as exc:
            whois_error = exc

        try:
            summary, facts = await self._rdap_lookup(target, client)
            return self.make_result(summary=summary, facts=facts)
        except ProviderError as rdap_error:
            if rdap_error.status == "not_found":
                if whois_error.status == "not_found":
                    raise ProviderError(
                        "not_found",
                        "No WHOIS or RDAP registration record found for this target.",
                    ) from rdap_error
                raise ProviderError(
                    "not_found",
                    "No RDAP registration record found; WHOIS also failed "
                    f"({whois_error.message}).",
                ) from rdap_error
            if whois_error.status == "not_found":
                raise ProviderError(
                    "error",
                    f"WHOIS found no record and the RDAP fallback failed ({rdap_error.message}).",
                ) from rdap_error
            raise ProviderError(
                "error",
                f"WHOIS failed ({whois_error.message}) and RDAP fallback failed "
                f"({rdap_error.message}).",
            ) from rdap_error
