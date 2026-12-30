"""VirusTotal API v3 provider (IP addresses and domains)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..core.models import CATEGORY_THREAT, SourceResult, Target
from ..core.numbers import safe_int
from ..core.text import dedupe, squash
from ..core.time import epoch_to_date
from .base import BaseProvider, ProviderError, request_json

API_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalProvider(BaseProvider):
    key = "virustotal"
    name = "VirusTotal"
    category = CATEGORY_THREAT
    weight = 0.40
    ttl_seconds = 15 * 60
    order = 10
    scope = "IP + domain"
    access = "API key"
    env_var = "VIRUSTOTAL_API_KEY"

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        api_key = self.settings.virustotal_api_key
        if not api_key:
            raise ProviderError("not_configured", "Add VIRUSTOTAL_API_KEY to enable this feed.")
        segment = "ip_addresses" if target.is_ip else "domains"
        url = f"{API_BASE}/{segment}/{quote(target.value, safe=':')}"
        data = await request_json(
            client,
            url,
            headers={"x-apikey": api_key},
            not_found_message="No VirusTotal report exists for this indicator yet.",
            auth_hint="VIRUSTOTAL_API_KEY",
        )
        if not isinstance(data, dict):
            raise ProviderError("error", "VirusTotal returned an unexpected response shape.")
        raw_data = data.get("data")
        if not isinstance(raw_data, dict):
            raise ProviderError("error", "VirusTotal returned an unexpected response shape.")
        attributes = raw_data.get("attributes") or {}
        if not isinstance(attributes, dict):
            raise ProviderError("error", "VirusTotal returned an unexpected response shape.")

        stats = attributes.get("last_analysis_stats") or {}
        if not isinstance(stats, dict):
            stats = {}
        malicious = max(0, safe_int(stats.get("malicious")))
        suspicious = max(0, safe_int(stats.get("suspicious")))
        harmless = max(0, safe_int(stats.get("harmless")))
        undetected = max(0, safe_int(stats.get("undetected")))
        total = malicious + suspicious + harmless + undetected
        if total <= 0:
            raise ProviderError(
                "error", "VirusTotal returned no engine verdicts for this indicator."
            )

        # Signal calibration: eight weighted detections saturate at 100.
        weighted_detections = malicious + 0.5 * suspicious
        score = min(100.0, (weighted_detections / 8.0) * 100.0)
        flagged = malicious + suspicious
        summary = (
            f"{flagged}/{total} engines flagged it — {malicious} malicious, "
            f"{suspicious} suspicious."
        )

        facts: list[tuple[str, Any]] = [
            (
                "Engine verdicts",
                f"{malicious} malicious · {suspicious} suspicious · "
                f"{harmless} harmless · {undetected} undetected",
            )
        ]

        votes = attributes.get("total_votes")
        if isinstance(votes, dict) and ("malicious" in votes or "harmless" in votes):
            vote_text = (
                f"{safe_int(votes.get('malicious'))} malicious · "
                f"{safe_int(votes.get('harmless'))} harmless"
            )
            if attributes.get("reputation") is not None:
                vote_text += f" · reputation {safe_int(attributes.get('reputation'))}"
            facts.append(("Community votes", vote_text))

        tags = attributes.get("tags")
        if isinstance(tags, list) and tags:
            clean_tags = dedupe(str(tag) for tag in tags)
            tag_text = ", ".join(clean_tags[:6])
            if len(clean_tags) > 6:
                tag_text += f" (+{len(clean_tags) - 6} more)"
            facts.append(("Tags", tag_text))

        categories = attributes.get("categories")
        if isinstance(categories, dict) and categories:
            category_values = dedupe(str(value) for value in categories.values())
            category_text = ", ".join(category_values[:4])
            if len(category_values) > 4:
                category_text += f" (+{len(category_values) - 4} more)"
            facts.append(("Categories", category_text))

        if target.is_ip:
            owner = squash(attributes.get("as_owner") or "", 100)
            asn = attributes.get("asn")
            network = squash(attributes.get("network") or "", 80)
            network_parts: list[str] = []
            if network:
                network_parts.append(network)
            if asn:
                network_parts.append(f"AS{asn}")
            if owner:
                network_parts.append(owner)
            if network_parts:
                facts.append(("Network", " · ".join(network_parts)))
        else:
            registrar = squash(attributes.get("registrar") or "", 120)
            if registrar:
                facts.append(("Registrar", registrar))

        last_analyzed = epoch_to_date(attributes.get("last_analysis_date"))
        if last_analyzed:
            facts.append(("Last analyzed", last_analyzed))

        gui_kind = "ip-address" if target.is_ip else "domain"
        link = f"https://www.virustotal.com/gui/{gui_kind}/{target.value}"
        return self.make_result(
            score=round(score, 1),
            summary=summary,
            facts=facts,
            link=link,
        )
