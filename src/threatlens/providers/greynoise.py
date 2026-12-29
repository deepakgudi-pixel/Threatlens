"""GreyNoise Community API provider (IP addresses only, keyless)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..core.models import CATEGORY_THREAT, SourceResult, Target
from ..core.text import squash
from ..core.time import iso_to_date
from .base import BaseProvider, ProviderError, request_json

API_BASE = "https://api.greynoise.io/v3/community"


class GreyNoiseProvider(BaseProvider):
    key = "greynoise"
    name = "GreyNoise"
    category = CATEGORY_THREAT
    weight = 0.15
    ttl_seconds = 60 * 60
    order = 40
    scope = "IP only"
    access = "Keyless / optional key"
    env_var = "GREYNOISE_API_KEY"
    not_applicable_reason = "GreyNoise Community only evaluates IP addresses."

    def applicable(self, target: Target) -> bool:
        return target.is_ip

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        headers: dict[str, str] = {}
        if self.settings.greynoise_api_key:
            headers["key"] = self.settings.greynoise_api_key
        url = f"{API_BASE}/{quote(target.value, safe=':')}"
        data = await request_json(
            client,
            url,
            headers=headers or None,
            not_found_message="Not observed by GreyNoise Community (no scanner activity on record).",
            auth_hint="GREYNOISE_API_KEY",
        )
        if not isinstance(data, dict):
            raise ProviderError("error", "GreyNoise returned an unexpected response shape.")

        classification = str(data.get("classification") or "").strip().lower()
        if classification not in {"malicious", "benign"}:
            raise ProviderError(
                "not_found", "GreyNoise has no malicious/benign classification for this IP."
            )

        noise = bool(data.get("noise"))
        riot = bool(data.get("riot"))
        if classification == "malicious":
            score = 100.0
            summary = "Classified malicious by GreyNoise Community."
            if noise:
                summary = "Classified malicious · internet scanner noise observed."
        else:
            score = 0.0
            summary = "Classified benign by GreyNoise Community."
            if riot:
                summary = "Classified benign · known business service (RIOT)."
            elif noise:
                summary = "Classified benign · common internet scanner noise."

        facts: list[tuple[str, Any]] = [
            ("Classification", classification.capitalize()),
            ("Scanner noise", "Yes" if noise else "No"),
            ("RIOT", "Known benign business" if riot else "No"),
        ]
        actor = squash(data.get("name") or "", 80)
        if actor and actor.lower() not in {"unknown", "none"}:
            facts.append(("Actor", actor))
        last_seen = iso_to_date(data.get("last_seen"))
        if last_seen:
            facts.append(("Last seen", last_seen))

        link = f"https://viz.greynoise.io/ip/{quote(target.value, safe=':')}"
        return self.make_result(
            score=score,
            summary=summary,
            facts=facts,
            link=link,
        )
