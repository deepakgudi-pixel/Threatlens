"""RDAP fallback lookup and response parsing via rdap.org."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import quote

import httpx

from ...core.models import Target
from ...core.text import dedupe, squash, truncate
from ..base import ProviderError, request_json
from .parsers import (
    EMAIL_RE,
    display_date,
    format_list,
    humanize_status,
    is_placeholder,
)


def _vcard_value(vcard: Any, key: str) -> str:
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    wanted = key.lower()
    for entry in vcard[1]:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        if str(entry[0]).lower() != wanted:
            continue
        value = entry[3]
        if isinstance(value, list):
            parts = [str(part).strip() for part in value if str(part).strip()]
            if parts:
                return "; ".join(parts)
        elif isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _walk_entities(entities: Any) -> Iterable[dict[str, Any]]:
    if not isinstance(entities, list):
        return
    queue: list[Any] = list(entities)
    while queue:
        entity = queue.pop(0)
        if not isinstance(entity, dict):
            continue
        yield entity
        children = entity.get("entities")
        if isinstance(children, list):
            queue.extend(children)


def _rdap_entities(data: dict[str, Any]) -> tuple[str, str, list[str]]:
    registrar = ""
    registrant = ""
    abuse_emails: list[str] = []
    for entity in _walk_entities(data.get("entities")):
        roles = {str(role).lower() for role in (entity.get("roles") or [])}
        vcard = entity.get("vcardArray")
        if "registrar" in roles and not registrar:
            value = _vcard_value(vcard, "fn") or _vcard_value(vcard, "org")
            if value and not is_placeholder(value):
                registrar = value
        if "registrant" in roles and not registrant:
            for key in ("fn", "org"):
                value = _vcard_value(vcard, key)
                if value and not is_placeholder(value):
                    registrant = value
                    break
        if "abuse" in roles:
            email = _vcard_value(vcard, "email")
            if email:
                abuse_emails.extend(EMAIL_RE.findall(email))
    cleaned_emails = dedupe(email.lower() for email in abuse_emails if not is_placeholder(email))
    return registrar, registrant, cleaned_emails


def _rdap_event_dates(data: dict[str, Any]) -> dict[str, str]:
    events: dict[str, str] = {}
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").strip().lower()
        date = str(event.get("eventDate") or "").strip()
        if action and date and action not in events:
            events[action] = date
    return events


def parse_rdap_domain(data: dict[str, Any]) -> tuple[str, list[tuple[str, Any]]]:
    registrar, registrant, abuse_emails = _rdap_entities(data)
    events = _rdap_event_dates(data)
    created = events.get("registration", "")
    expires = events.get("expiration", "")
    updated = events.get("last changed", "") or events.get("last update", "")

    raw_nameservers = data.get("nameservers")
    nameservers: list[str] = []
    if isinstance(raw_nameservers, list):
        for server in raw_nameservers:
            if isinstance(server, dict) and server.get("ldhName"):
                nameservers.append(str(server["ldhName"]).lower().rstrip("."))

    raw_statuses = data.get("status")
    statuses: list[str] = []
    if isinstance(raw_statuses, list):
        for status in raw_statuses:
            cleaned = humanize_status(str(status))
            if cleaned:
                statuses.append(cleaned)

    facts: list[tuple[str, Any]] = []
    if registrar:
        facts.append(("Registrar", registrar))
    if created:
        facts.append(("Registered", display_date(created)))
    if expires:
        facts.append(("Expires", display_date(expires)))
    if updated:
        facts.append(("Updated", display_date(updated)))
    if nameservers:
        facts.append(("Nameservers", format_list(dedupe(nameservers), 4)))
    if statuses:
        facts.append(("Status", format_list(dedupe(statuses), 3)))
    if registrant:
        facts.append(("Registrant", registrant))
    if abuse_emails:
        facts.append(("Abuse contact", format_list(abuse_emails, 2)))
    if not facts:
        raise ProviderError("not_found", "RDAP returned no usable registration fields.")
    facts.append(("Source", "RDAP fallback · rdap.org"))

    summary_parts: list[str] = []
    if registrar:
        summary_parts.append(truncate(registrar, 90))
    if created:
        summary_parts.append(f"registered {display_date(created)}")
    elif expires:
        summary_parts.append(f"expires {display_date(expires)}")
    if not summary_parts:
        summary_parts.append("RDAP registration record")
    return " · ".join(summary_parts), facts


def parse_rdap_ip(data: dict[str, Any]) -> tuple[str, list[tuple[str, Any]]]:
    _registrar, registrant, abuse_emails = _rdap_entities(data)
    events = _rdap_event_dates(data)
    created = events.get("registration", "")
    updated = events.get("last changed", "")

    name = squash(data.get("name") or "", 100)
    handle = squash(data.get("handle") or "", 100)
    start = squash(data.get("startAddress") or "", 60)
    end = squash(data.get("endAddress") or "", 60)
    country = squash(data.get("country") or "", 10)

    network_label = name or handle
    range_label = f"{start} – {end}" if start and end else ""
    if not range_label:
        cidrs = data.get("cidr0_cidrs")
        if isinstance(cidrs, list) and cidrs and isinstance(cidrs[0], dict):
            prefix = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix") or ""
            length = cidrs[0].get("length")
            if prefix and length is not None:
                range_label = f"{prefix}/{length}"

    facts: list[tuple[str, Any]] = []
    if network_label or range_label:
        bits = [bit for bit in (network_label, range_label) if bit]
        facts.append(("Network", " · ".join(bits)))
    if registrant:
        facts.append(("Organization", registrant))
    if country:
        facts.append(("Country", country))
    if abuse_emails:
        facts.append(("Abuse contact", format_list(abuse_emails, 2)))
    if created:
        facts.append(("Registered", display_date(created)))
    if updated:
        facts.append(("Updated", display_date(updated)))
    if not facts:
        raise ProviderError("not_found", "RDAP returned no usable registration fields.")
    facts.append(("Source", "RDAP fallback · rdap.org"))

    summary_parts = [part for part in (registrant, country, network_label) if part]
    if not summary_parts:
        summary_parts.append(network_label or range_label or "IP registration record")
    return " · ".join(summary_parts), facts


async def fetch_rdap(
    target: Target, client: httpx.AsyncClient
) -> tuple[str, list[tuple[str, Any]]]:
    """Query rdap.org for a domain or IP and return a summary plus facts."""
    kind = "domain" if target.is_domain else "ip"
    url = f"https://rdap.org/{kind}/{quote(target.value, safe=':')}"
    data = await request_json(
        client,
        url,
        not_found_message="No RDAP record found for this indicator.",
        follow_redirects=True,
    )
    if not isinstance(data, dict):
        raise ProviderError("error", "RDAP returned an unexpected response shape.")
    if target.is_domain:
        return parse_rdap_domain(data)
    return parse_rdap_ip(data)
