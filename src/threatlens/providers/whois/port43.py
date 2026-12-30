"""Raw port-43 WHOIS socket client and referral-host validation."""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from urllib.parse import urlsplit

from ..base import ProviderError

IANA_WHOIS = "whois.iana.org"
MAX_WHOIS_BYTES = 256 * 1024
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _is_public_ip(raw_ip: str) -> bool:
    try:
        address = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast


def _resolve_public_ips(server: str) -> list[str]:
    infos = socket.getaddrinfo(server, 43, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        if not _is_public_ip(raw_ip):
            raise ProviderError("error", f"WHOIS server {server} resolved to a non-public address.")
        if raw_ip not in ips:
            ips.append(raw_ip)
    if not ips:
        raise ProviderError("error", f"WHOIS server {server} could not be resolved.")
    return ips


def _remaining_timeout(deadline: float, server: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProviderError("error", f"WHOIS query to {server} timed out.")
    return remaining


def query_whois(server: str, query: str, timeout: float) -> str:
    """Send one WHOIS query over TCP/43 and return the decoded response."""
    deadline = time.monotonic() + timeout
    try:
        public_ips = _resolve_public_ips(server)
        last_error: OSError | None = None
        sock: socket.socket | None = None
        for ip_address in public_ips:
            remaining = _remaining_timeout(deadline, server)
            try:
                sock = socket.create_connection((ip_address, 43), timeout=remaining)
                break
            except TimeoutError:
                raise
            except OSError as exc:
                last_error = exc
        if sock is None:
            if last_error is not None:
                raise last_error
            raise ProviderError("error", f"WHOIS server {server} could not be resolved.")

        with sock:
            sock.settimeout(_remaining_timeout(deadline, server))
            sock.sendall((query + "\r\n").encode("ascii", errors="ignore"))
            chunks: list[bytes] = []
            total = 0
            while total < MAX_WHOIS_BYTES:
                sock.settimeout(_remaining_timeout(deadline, server))
                chunk = sock.recv(min(65536, MAX_WHOIS_BYTES - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except ProviderError:
        raise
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
