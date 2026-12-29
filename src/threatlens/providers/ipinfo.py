"""IPinfo geolocation / ASN context provider (IP addresses only)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from ..core.models import CATEGORY_CONTEXT, SourceResult, Target
from ..core.text import squash
from .base import BaseProvider, ProviderError, request_json

API_BASE = "https://ipinfo.io"
_ASN_ORG_RE = re.compile(r"^(AS\d+)\s+(.+)$")


class IPinfoProvider(BaseProvider):
    key = "ipinfo"
    name = "IPinfo"
    category = CATEGORY_CONTEXT
    weight = 0.0
    ttl_seconds = 24 * 60 * 60
    order = 50
    scope = "IP only"
    access = "Keyless / optional token"
    env_var = "IPINFO_TOKEN"
    not_applicable_reason = "IPinfo geolocation only evaluates IP addresses."

    def applicable(self, target: Target) -> bool:
        return target.is_ip

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        url = f"{API_BASE}/{quote(target.value, safe=':')}/json"
        headers: dict[str, str] = {}
        token = self.settings.ipinfo_token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = await request_json(
            client,
            url,
            headers=headers or None,
            not_found_message="IPinfo has no record for this IP address.",
            auth_hint="IPINFO_TOKEN",
        )
        if not isinstance(data, dict):
            raise ProviderError("error", "IPinfo returned an unexpected response shape.")

        link = f"https://ipinfo.io/{quote(target.value, safe=':')}"
        if data.get("bogon"):
            return self.make_result(
                summary="Non-public / bogon address — no public geolocation.",
                facts=[("Bogon", "Yes"), ("IP", str(data.get("ip") or target.value))],
                link=link,
            )

        org = squash(data.get("org") or "", 120)
        asn = ""
        as_name = org
        match = _ASN_ORG_RE.match(org)
        if match:
            asn = match.group(1)
            as_name = match.group(2).strip()

        city = squash(data.get("city") or "", 60)
        region = squash(data.get("region") or "", 60)
        country = squash(data.get("country") or "", 10)
        location = ", ".join(part for part in (city, region, country) if part)

        summary_parts = [part for part in (as_name or org, location or country) if part]
        summary = " · ".join(summary_parts) or target.value

        facts: list[tuple[str, Any]] = []
        if as_name or org:
            facts.append(("Organization", as_name or org))
        if asn:
            facts.append(("ASN", asn))
        if location:
            facts.append(("Location", location))
        if data.get("hostname"):
            facts.append(("Hostname", str(data.get("hostname"))))
        if data.get("loc"):
            facts.append(("Coordinates", str(data.get("loc"))))
        if data.get("timezone"):
            facts.append(("Timezone", str(data.get("timezone"))))
        facts.append(
            ("Access", "Authenticated with IPINFO_TOKEN" if token else "Keyless (rate-limited)")
        )

        return self.make_result(summary=summary, facts=facts, link=link)
