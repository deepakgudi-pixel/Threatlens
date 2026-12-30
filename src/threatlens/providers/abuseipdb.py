"""AbuseIPDB API v2 provider (IP addresses only)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..core.models import CATEGORY_THREAT, SourceResult, Target
from ..core.numbers import clamp, safe_float, safe_int
from ..core.text import squash
from ..core.time import iso_to_date
from .base import BaseProvider, ProviderError, request_json

API_URL = "https://api.abuseipdb.com/api/v2/check"
LOOKBACK_DAYS = 90


class AbuseIPDBProvider(BaseProvider):
    key = "abuseipdb"
    name = "AbuseIPDB"
    category = CATEGORY_THREAT
    weight = 0.30
    ttl_seconds = 6 * 60 * 60
    order = 20
    scope = "IP only"
    access = "API key"
    env_var = "ABUSEIPDB_API_KEY"
    not_applicable_reason = "AbuseIPDB only evaluates IP addresses."

    def applicable(self, target: Target) -> bool:
        return target.is_ip

    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        api_key = self.settings.abuseipdb_api_key
        if not api_key:
            raise ProviderError("not_configured", "Add ABUSEIPDB_API_KEY to enable this feed.")
        data = await request_json(
            client,
            API_URL,
            params={
                "ipAddress": target.value,
                "maxAgeInDays": LOOKBACK_DAYS,
                "verbose": "true",
            },
            headers={"Key": api_key, "Accept": "application/json"},
            not_found_message="No AbuseIPDB record exists for this IP address.",
            auth_hint="ABUSEIPDB_API_KEY",
        )
        payload = data.get("data") if isinstance(data, dict) else None
        if not isinstance(payload, dict):
            raise ProviderError("error", "AbuseIPDB returned an unexpected response shape.")
        raw_score = payload.get("abuseConfidenceScore")
        if raw_score is None:
            raise ProviderError("error", "AbuseIPDB response did not include a confidence score.")
        parsed_score = safe_float(raw_score)
        if parsed_score is None:
            raise ProviderError("error", "AbuseIPDB returned an invalid confidence score.")
        score = clamp(parsed_score)

        total_reports = max(0, safe_int(payload.get("totalReports")))
        reporters = max(0, safe_int(payload.get("numDistinctUsers")))
        if total_reports == 0:
            summary = (
                f"No abuse reports in the last {LOOKBACK_DAYS} days (confidence {score:.0f}%)."
            )
        else:
            report_word = "report" if total_reports == 1 else "reports"
            reporter_word = "reporter" if reporters == 1 else "reporters"
            summary = (
                f"Confidence {score:.0f}% from {total_reports} {report_word} by "
                f"{reporters} {reporter_word} in {LOOKBACK_DAYS} days."
            )

        facts: list[tuple[str, Any]] = [
            (
                f"Reports ({LOOKBACK_DAYS}d)",
                f"{total_reports} reports · {reporters} distinct reporters",
            )
        ]
        last_reported = iso_to_date(payload.get("lastReportedAt"))
        if last_reported:
            facts.append(("Last reported", last_reported))

        isp = squash(payload.get("isp") or "", 90)
        usage = squash(payload.get("usageType") or "", 80)
        country = squash(payload.get("countryCode") or "", 10)
        network_bits = [bit for bit in (isp, usage, country) if bit]
        if network_bits:
            facts.append(("Network", " · ".join(network_bits)))

        hostnames = payload.get("hostnames")
        if isinstance(hostnames, list) and hostnames:
            cleaned = [str(h) for h in hostnames if str(h).strip()]
            if cleaned:
                text = ", ".join(cleaned[:3])
                if len(cleaned) > 3:
                    text += f" (+{len(cleaned) - 3} more)"
                facts.append(("Hostnames", text))

        flags: list[str] = []
        if payload.get("isTor"):
            flags.append("Tor exit node")
        if payload.get("isWhitelisted"):
            flags.append("on AbuseIPDB whitelist")
        if payload.get("isPublic") is False:
            flags.append("not a public IP")
        if flags:
            facts.append(("Flags", " · ".join(flags)))

        link = f"https://www.abuseipdb.com/check/{quote(target.value, safe=':')}"
        result = self.make_result(
            score=round(score, 1),
            summary=summary,
            facts=facts,
            link=link,
        )
        return result
