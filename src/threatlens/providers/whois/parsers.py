"""Parsers and normalisers for port-43 WHOIS and RDAP registration records."""

from __future__ import annotations

import re
from typing import Any

from ...core.text import dedupe, truncate
from ..base import ProviderError

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
NOT_FOUND_RE = re.compile(
    r"no match(?:es)?(?: found)?|no entries found|no data found|not found|"
    r"no object found|no whois data|status:\s*free|is available for registration|"
    r"no matching record|does not exist",
    re.IGNORECASE,
)
PLACEHOLDER_RE = re.compile(
    r"redacted|not disclosed|data protected|statutory masking|gdpr masked|"
    r"non-public data|^none$|^n/?a$|^null$|^unknown$|^-+$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Generic text helpers
# ---------------------------------------------------------------------------


def clean_value(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().strip('"').strip("'")


def is_placeholder(value: str) -> bool:
    cleaned = clean_value(value)
    return not cleaned or bool(PLACEHOLDER_RE.search(cleaned))


def first_field(texts: list[str], patterns: list[str]) -> str:
    for text in texts:
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
            if not match:
                continue
            value = clean_value(match.group(1))
            if not is_placeholder(value):
                return value
    return ""


def all_fields(texts: list[str], patterns: list[str]) -> list[str]:
    values: list[str] = []
    for text in texts:
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
                value = clean_value(match.group(1))
                if not is_placeholder(value):
                    values.append(value)
    return values


def display_date(value: str) -> str:
    if not value:
        return ""
    match = re.search(r"\d{4}-\d{2}-\d{2}", value)
    if match:
        return match.group(0)
    match = re.search(r"\d{1,2}[ -][A-Za-z]{3}[ -]\d{4}", value)
    if match:
        return match.group(0)
    return truncate(value, 24)


def humanize_status(value: str) -> str:
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", value.strip())
    text = text.replace("_", " ").strip().lower()
    return re.sub(r"\s+", " ", text)


def whois_status(value: str) -> str:
    # WHOIS status lines often append an ICANN URL: keep only the status token.
    cleaned = clean_value(value)
    token = cleaned.split()[0] if cleaned else ""
    return humanize_status(token)


def format_list(values: list[str], limit: int) -> str:
    if not values:
        return ""
    shown = values[:limit]
    text = ", ".join(shown)
    if len(values) > limit:
        text += f" (+{len(values) - limit} more)"
    return text


def extract_emails(texts: list[str]) -> list[str]:
    found: list[str] = []
    explicit = (
        r"^[ \t]*(?:Registrar Abuse Contact Email|OrgAbuseEmail|abuse-mailbox)[ \t]*:[ \t]*(.+)$"
    )
    for text in texts:
        for match in re.finditer(explicit, text, re.IGNORECASE | re.MULTILINE):
            found.extend(EMAIL_RE.findall(match.group(1)))
    if not found:
        for text in texts:
            for line in text.splitlines():
                if "abuse" in line.lower():
                    found.extend(EMAIL_RE.findall(line))
    if not found:
        for text in texts:
            for email in EMAIL_RE.findall(text):
                if "abuse" in email.lower():
                    found.append(email)

    cleaned: list[str] = []
    for email in found:
        candidate = email.strip().strip(".,;:<>()[]").lower()
        if not candidate or is_placeholder(candidate) or len(candidate) > 254:
            continue
        cleaned.append(candidate)
    return dedupe(cleaned)


# ---------------------------------------------------------------------------
# Port-43 WHOIS field extraction
# ---------------------------------------------------------------------------


def domain_facts_and_summary(
    primary: str,
    secondary: str | None,
    servers: list[str],
) -> tuple[str, list[tuple[str, Any]]]:
    texts = [text for text in (primary, secondary) if text]
    registrar = first_field(
        texts,
        [
            r"^[ \t]*Registrar:[ \t]*(.+)$",
            r"^[ \t]*Sponsoring Registrar:[ \t]*(.+)$",
        ],
    )
    created = first_field(
        texts,
        [
            r"^[ \t]*Creation Date:[ \t]*(.+)$",
            r"^[ \t]*Created(?: On)?:[ \t]*(.+)$",
            r"^[ \t]*Created Date:[ \t]*(.+)$",
            r"^[ \t]*Registered on:[ \t]*(.+)$",
            r"^[ \t]*Registration Time:[ \t]*(.+)$",
            r"^[ \t]*created:[ \t]*(.+)$",
        ],
    )
    expires = first_field(
        texts,
        [
            r"^[ \t]*Registrar Registration Expiration Date:[ \t]*(.+)$",
            r"^[ \t]*Registry Expiry Date:[ \t]*(.+)$",
            r"^[ \t]*Expiration Date:[ \t]*(.+)$",
            r"^[ \t]*Expiry Date:[ \t]*(.+)$",
            r"^[ \t]*Expiration Time:[ \t]*(.+)$",
            r"^[ \t]*expires:[ \t]*(.+)$",
            r"^[ \t]*paid-till:[ \t]*(.+)$",
        ],
    )
    updated = first_field(
        texts,
        [
            r"^[ \t]*Updated Date:[ \t]*(.+)$",
            r"^[ \t]*Last Updated On:[ \t]*(.+)$",
            r"^[ \t]*Last Modified:[ \t]*(.+)$",
            r"^[ \t]*last-update:[ \t]*(.+)$",
        ],
    )

    raw_statuses = all_fields(texts, [r"^[ \t]*(?:Domain Status|status):[ \t]*(.+)$"])
    statuses = dedupe(whois_status(value) for value in raw_statuses)
    statuses = [status for status in statuses if status]

    raw_nameservers = all_fields(
        texts,
        [
            r"^[ \t]*(?:Name Server|nserver|Name servers?):[ \t]*([^\s,]+)",
        ],
    )
    nameservers = dedupe(
        (value.lower().rstrip(".") for value in raw_nameservers if "." in value),
    )

    registrant_org = first_field(
        texts,
        [
            r"^[ \t]*Registrant Organization:[ \t]*(.+)$",
            r"^[ \t]*Registrant Organisation:[ \t]*(.+)$",
            r"^[ \t]*Registrant:[ \t]*(.+)$",
            r"^[ \t]*Registrant Name:[ \t]*(.+)$",
        ],
    )
    registrant_country = first_field(texts, [r"^[ \t]*Registrant Country(?:/Economy)?:[ \t]*(.+)$"])
    registrant = ""
    if registrant_org:
        registrant = registrant_org
        if registrant_country:
            registrant += f" ({registrant_country})"

    abuse_emails = extract_emails(texts)
    dnssec = first_field(texts, [r"^[ \t]*DNSSEC:[ \t]*(\S+.*)$"])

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
        facts.append(("Nameservers", format_list(nameservers, 4)))
    if statuses:
        facts.append(("Status", format_list(statuses, 3)))
    if registrant:
        facts.append(("Registrant", registrant))
    if abuse_emails:
        facts.append(("Abuse contact", format_list(abuse_emails, 2)))
    if dnssec:
        facts.append(("DNSSEC", dnssec))
    if not facts:
        raise ProviderError("not_found", "WHOIS returned no usable registration fields.")

    facts.append(("Source", "WHOIS port 43 · " + " → ".join(servers)))
    summary_parts: list[str] = []
    if registrar:
        summary_parts.append(truncate(registrar, 90))
    if created:
        summary_parts.append(f"registered {display_date(created)}")
    elif expires:
        summary_parts.append(f"expires {display_date(expires)}")
    if not summary_parts:
        summary_parts.append(
            f"{len(nameservers)} nameservers" if nameservers else "Registration record"
        )
    return " · ".join(summary_parts), facts


def ip_facts_and_summary(
    primary: str,
    secondary: str | None,
    servers: list[str],
) -> tuple[str, list[tuple[str, Any]]]:
    texts = [text for text in (primary, secondary) if text]
    netrange = first_field(texts, [r"^[ \t]*(?:NetRange|inetnum|inet6num):[ \t]*(.+)$"])
    netname = first_field(texts, [r"^[ \t]*(?:NetName|netname):[ \t]*(.+)$"])
    nethandle = first_field(texts, [r"^[ \t]*NetHandle:[ \t]*(.+)$"])
    cidr = first_field(texts, [r"^[ \t]*CIDR:[ \t]*(.+)$"])
    org = first_field(
        texts,
        [
            r"^[ \t]*OrgName:[ \t]*(.+)$",
            r"^[ \t]*Organization:[ \t]*(.+)$",
            r"^[ \t]*org-name:[ \t]*(.+)$",
            r"^[ \t]*owner:[ \t]*(.+)$",
            r"^[ \t]*Organisation:[ \t]*(.+)$",
            r"^[ \t]*org:[ \t]*(.+)$",
            r"^[ \t]*descr:[ \t]*(.+)$",
        ],
    )
    country = first_field(texts, [r"^[ \t]*Country:[ \t]*([A-Za-z]{2})[ \t]*$"])
    if country:
        country = country.upper()
    origin = first_field(texts, [r"^[ \t]*(?:OriginAS|origin|aut-num):[ \t]*([^\s,]+)"])
    created = first_field(texts, [r"^[ \t]*(?:RegDate|created|created-date):[ \t]*(.+)$"])
    updated = first_field(texts, [r"^[ \t]*(?:Updated|last-modified):[ \t]*(.+)$"])
    abuse_emails = extract_emails(texts)

    net_label = ""
    if netname and nethandle:
        net_label = f"{netname} ({nethandle})"
    elif netname:
        net_label = netname
    elif nethandle:
        net_label = nethandle
    range_label = netrange or cidr

    facts: list[tuple[str, Any]] = []
    if net_label or range_label:
        network_bits = [bit for bit in (net_label, range_label) if bit]
        facts.append(("Network", " · ".join(network_bits)))
    if org:
        facts.append(("Organization", org))
    if country:
        facts.append(("Country", country))
    if origin:
        facts.append(("Origin AS", origin))
    if abuse_emails:
        facts.append(("Abuse contact", format_list(abuse_emails, 2)))
    if created:
        facts.append(("Registered", display_date(created)))
    if updated:
        facts.append(("Updated", display_date(updated)))
    if not facts:
        raise ProviderError("not_found", "WHOIS returned no usable registration fields.")

    facts.append(("Source", "WHOIS port 43 · " + " → ".join(servers)))
    summary_parts = [part for part in (org, country, netname or netrange) if part]
    if not summary_parts:
        summary_parts.append(net_label or "IP registration record")
    return " · ".join(summary_parts), facts
