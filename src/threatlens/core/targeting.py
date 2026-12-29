"""Parse, defang-clean, validate, and normalise analyst input."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .models import Target

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_ALLOWED_SCHEMES = {"http", "https"}


class TargetError(ValueError):
    """Raised when analyst input is not a usable IP address or domain."""


def _refang(raw: str) -> str:
    text = raw.strip()
    # Handle bracketed/parenthesised dot and colon defangs, then hxxp variants.
    replacements = (
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[:]", ":"),
        ("[://]", "://"),
        ("hxxps://", "https://"),
        ("hxxp://", "http://"),
        ("hxxps:", "https:"),
        ("hxxp:", "http:"),
        ("fxp://", "ftp://"),
        ("fxp:", "ftp:"),
    )
    # Loop because nested variants such as hxxp[:]// need two passes.
    for _ in range(4):
        previous = text
        for old, new in replacements:
            text = re.sub(re.escape(old), new, text, flags=re.IGNORECASE)
        text = text.replace("[@]", "@").replace("(@)", "@")
        if text == previous:
            break
    return text.strip()


def _parse_ip(value: str) -> Target | None:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        return None
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    # Public, private, and loopback addresses are all accepted for lookup; the
    # report's context sources make it clear when an address is non-public.
    return Target(
        input="",
        value=str(address),
        kind="ip",
        ip_version=address.version,
    )


def _normalise_domain(host: str) -> str:
    host = host.strip().rstrip(".")
    if not host:
        raise TargetError("The input does not contain a hostname.")
    if "*" in host:
        raise TargetError("Enter a concrete hostname, not a wildcard.")
    if any(ch.isspace() for ch in host):
        raise TargetError("A hostname cannot contain spaces.")
    if len(host) > 253:
        raise TargetError("The hostname is longer than 253 characters.")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise TargetError("The domain contains characters that are not valid in IDNA.") from None
    if len(ascii_host) > 253:
        raise TargetError("The hostname is longer than 253 characters after IDNA encoding.")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise TargetError(
            "Enter a public domain with a TLD (for example example.com), not a single label."
        )
    if any(not label for label in labels):
        raise TargetError("The domain contains an empty label.")
    for label in labels:
        if len(label) > 63 or not _LABEL_RE.match(label):
            raise TargetError(
                f"Invalid domain label '{label}'. Labels may contain letters, digits, and "
                "hyphens, but cannot start or end with a hyphen."
            )
    if not _TLD_RE.match(labels[-1]):
        raise TargetError(
            "That does not look like a valid IP address or public domain (check the TLD)."
        )
    return ascii_host


def parse_target(raw: str) -> Target:
    """Return a normalised Target or raise TargetError with a helpful message.

    Accepts plain IPs and domains, bracketed IPv6, URLs, host:port values, and
    common defanged forms such as ``hxxps://evil[.]example[.]com/login``.
    """
    if not isinstance(raw, str):
        raise TargetError("Indicator must be text.")
    original = raw.strip()
    if not original:
        raise TargetError("Enter an IP address or domain name.")
    if len(original) > 2048:
        raise TargetError("Input is too long to be a single IP address or domain.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in original):
        raise TargetError("Input contains control characters.")

    text = _refang(original)

    # Direct IP first (including bracketed IPv6).
    ip_target = _parse_ip(text)
    if ip_target is not None:
        return Target(
            input=original, value=ip_target.value, kind="ip", ip_version=ip_target.ip_version
        )

    host_text: str | None = None

    # Full URL.
    if "://" in text:
        try:
            parsed = urlsplit(text)
            scheme = (parsed.scheme or "").lower()
            if scheme and scheme not in _ALLOWED_SCHEMES:
                raise TargetError(
                    f"Unsupported URL scheme '{scheme}'. Use a domain/IP or an http(s) URL."
                )
            host_text = parsed.hostname
            _ = parsed.port  # forces validation of a numeric port
        except ValueError as exc:
            raise TargetError(f"Could not parse the URL: {exc}") from exc
        if not host_text:
            raise TargetError("The URL does not contain a hostname.")
    else:
        # Bare hostname, host:port, or scheme-less URL such as example.com/path.
        candidate = text
        if "/" in candidate or "?" in candidate or "#" in candidate or ":" in candidate:
            try:
                parsed = urlsplit("//" + candidate)
                host_text = parsed.hostname
                _ = parsed.port  # forces validation of a numeric port
            except ValueError as exc:
                raise TargetError(f"Could not parse that host or URL: {exc}") from exc
        else:
            host_text = candidate

    if not host_text:
        raise TargetError("Could not find an IP address or domain in the input.")

    # A URL may contain an IP host (e.g. https://8.8.8.8/path).
    ip_target = _parse_ip(host_text)
    if ip_target is not None:
        return Target(
            input=original, value=ip_target.value, kind="ip", ip_version=ip_target.ip_version
        )

    domain = _normalise_domain(host_text)
    return Target(input=original, value=domain, kind="domain", ip_version=None)
