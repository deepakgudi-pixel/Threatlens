"""Raw port-43 WHOIS socket client and referral-host validation."""

from __future__ import annotations

import re
import socket
from urllib.parse import urlsplit

from ..base import ProviderError

IANA_WHOIS = "whois.iana.org"
MAX_WHOIS_BYTES = 256 * 1024
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def query_whois(server: str, query: str, timeout: float) -> str:
    """Send one WHOIS query over TCP/43 and return the decoded response."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall((query + "\r\n").encode("ascii", errors="ignore"))
            chunks: list[bytes] = []
            total = 0
            while total < MAX_WHOIS_BYTES:
                chunk = sock.recv(min(65536, MAX_WHOIS_BYTES - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except TimeoutError as exc:
        raise ProviderError("error", f"WHOIS query to {server} timed out.") from exc
    except socket.gaierror as exc:
        raise ProviderError("error", f"WHOIS server {server} could not be resolved.") from exc
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ProviderError("error", f"WHOIS query to {server} failed ({reason}).") from exc
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return text.replace("\x00", "")


def _valid_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if host in {"localhost", IANA_WHOIS} or host.endswith(".local"):
        return False
    return bool(HOST_RE.match(host))


def host_from_value(raw: str) -> str:
    """Extract a safe referral hostname from an IANA or registry field value."""
    value = (raw or "").strip().strip("<>").rstrip(".,;")
    if not value:
        return ""
    candidate = value if "://" in value else "//" + value
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return host if _valid_host(host) else ""
