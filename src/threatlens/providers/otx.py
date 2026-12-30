"""AlienVault OTX provider (keyless or with OTX_API_KEY)."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import quote

import httpx

from ..core.models import CATEGORY_THREAT, SourceResult, Target
from ..core.numbers import safe_int
from ..core.text import dedupe, truncate
from .base import BaseProvider, ProviderError, request_json

API_BASE = "https://otx.alienvault.com/api/v1/indicators"


def _validation_items(data: dict[str, Any]) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    raw = data.get("validation")
    if not isinstance(raw, list):
        return items
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        items.append(
            {
                "source": str(entry.get("source") or "").strip(),
                "name": str(entry.get("name") or "").strip(),
                "message": str(entry.get("message") or "").strip(),
            }
        )
    return items


_CLEAN_OVERRIDE_RE = re.compile(r"\b(?:whitelisted|whitelist|false\s+positive)\b")
_NEGATED_BEFORE_RE = re.compile(
    r"\b(?:not|no|never|removed|deleted|dropped|expired|rejected|no\s+longer)"
    r"(?:\s+(?:a|an|the|on|in|from|longer|to|be|being|as)){0,3}\s*$"
)
_NEGATED_AFTER_RE = re.compile(
    r"^\s*(?:(?:report|request|claim|entry|flag|status)\s+)?"
    r"(?:rejected|denied|dismissed|removed|expired|revoked|cleared)\b"
    r"|^\s*[:=]\s*(?:no|false|none|rejected|denied)\b"
)


def _mentions_clean_override(text: str) -> bool:
    for match in _CLEAN_OVERRIDE_RE.finditer(text):
        before = text[max(0, match.start() - 32) : match.start()]
        after = text[match.end() : match.end() + 28]
        if _NEGATED_BEFORE_RE.search(before) or _NEGATED_AFTER_RE.search(after):
            continue
        return True
    return False


def _clean_list_reasons(items: list[dict[str, str]]) -> list[str]:
    reasons: list[str] = []
    for item in items:
        source = item["source"].lower()
        combined = f"{item['source']} {item['name']} {item['message']}".lower()
        if source in {"whitelist", "false_positive"} or _mentions_clean_override(combined):
            reason = item["message"] or item["name"] or item["source"]
            if reason:
                reasons.append(reason)
    return dedupe(reasons, lowercase=True)


class OTXProvider(BaseProvider):
    key = "otx"
    name = "AlienVault OTX"
    category = CATEGORY_THREAT
    weight = 0.15
    ttl_seconds = 60 * 60
    order = 30
    scope = "IP + domain"
    access = "Keyless / optional key"
    env_var = "OTX_API_KEY"

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        if target.is_ip:
            section = "IPv4" if target.ip_version == 4 else "IPv6"
        else:
            section = "domain"
        url = f"{API_BASE}/{section}/{quote(target.value, safe=':')}/general"
        headers: dict[str, str] = {}
        if self.settings.otx_api_key:
            headers["X-OTX-API-KEY"] = self.settings.otx_api_key
        data = await request_json(
            client,
            url,
            headers=headers or None,
            not_found_message="No AlienVault OTX record exists for this indicator.",
            auth_hint="OTX_API_KEY",
        )
        if not isinstance(data, dict):
            raise ProviderError("error", "AlienVault OTX returned an unexpected response shape.")

        pulse_info = data.get("pulse_info")
        if not isinstance(pulse_info, dict):
            pulse_info = {}
        pulses = pulse_info.get("pulses")
        if not isinstance(pulses, list):
            pulses = []
        count = pulse_info.get("count")
        pulse_count = safe_int(count, len(pulses)) if count is not None else len(pulses)
        pulse_count = max(0, pulse_count)

        validations = _validation_items(data)
        clean_reasons = _clean_list_reasons(validations)
        # OTX also records accepted community false-positive assessments here.
        fp_reports = data.get("false_positive")
        if isinstance(fp_reports, list):
            for report in fp_reports:
                if not isinstance(report, dict):
                    continue
                assessment = str(report.get("assessment") or "").strip().lower()
                if assessment == "accepted" and not clean_reasons:
                    clean_reasons = ["Community false-positive report accepted by OTX"]
        validation_names = dedupe(
            item["name"] or item["message"] or item["source"] for item in validations
        )

        facts: list[tuple[str, Any]] = [("Pulses", str(pulse_count))]
        if validation_names:
            text = "; ".join(truncate(name, 60) for name in validation_names[:4])
            if len(validation_names) > 4:
                text += f" (+{len(validation_names) - 4} more)"
            facts.append(("Validation", text))

        if clean_reasons:
            score = 0.0
            if pulse_count:
                summary = (
                    f"{pulse_count} pulses, but OTX validation flags it as whitelisted "
                    "or a known false positive."
                )
            else:
                summary = (
                    "No pulses; OTX validation flags it as whitelisted or a known false positive."
                )
        elif pulse_count == 0:
            score = 0.0
            summary = "No OTX pulses reference this indicator."
        else:
            score = round(100.0 * (1.0 - math.exp(-pulse_count / 6.0)), 1)
            pulse_word = "pulse" if pulse_count == 1 else "pulses"
            verb = "references" if pulse_count == 1 else "reference"
            summary = f"{pulse_count} community {pulse_word} {verb} this indicator."

            pulse_names = dedupe(
                truncate(pulse.get("name"), 64)
                for pulse in pulses
                if isinstance(pulse, dict) and pulse.get("name")
            )
            if pulse_names:
                text = "; ".join(pulse_names[:3])
                if len(pulse_names) > 3:
                    text += f" (+{len(pulse_names) - 3} more)"
                facts.append(("Top pulses", text))

        reputation = data.get("reputation")
        if reputation not in (None, 0, "0"):
            facts.append(("Reputation", str(reputation)))

        indicator_kind = "ip" if target.is_ip else "domain"
        link = f"https://otx.alienvault.com/indicator/{indicator_kind}/{target.value}"
        return self.make_result(
            score=round(score, 1),
            summary=summary,
            facts=facts,
            link=link,
        )
