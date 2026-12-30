"""Tests for the raw port-43 WHOIS socket client and referral validation."""

from __future__ import annotations

import socket

import pytest

from threatlens.providers.base import ProviderError
from threatlens.providers.whois import port43


class FakeSocket:
    def __init__(self, chunks: list[bytes] | None = None, error: OSError | None = None):
        self.chunks = list(chunks or [])
        self.error = error
        self.sent: list[bytes] = []
        self.timeouts: list[float] = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.closed = True

    def settimeout(self, timeout: float) -> None:
        self.timeouts.append(timeout)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, size: int) -> bytes:
        if self.error is not None:
            raise self.error
        if not self.chunks:
            return b""
        return self.chunks.pop(0)


def fake_addrinfo(*ips: str):
    def resolve(host, port, type=0):
        return [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (ip, port),
            )
            for ip in ips
        ]

    return resolve


def test_query_whois_sends_crlf_query_and_decodes_response(monkeypatch):
    sock = FakeSocket([b"domain: ", b"example.com\x00\r\n"])
    calls: list[tuple[tuple[str, int], float]] = []

    def fake_create_connection(address, timeout):
        calls.append((address, timeout))
        return sock

    monkeypatch.setattr(port43.socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)
    result = port43.query_whois("whois.example", "example.com", 2.5)

    assert len(calls) == 1
    assert calls[0][0] == ("93.184.216.34", 43)
    assert 0 < calls[0][1] <= 2.5
    assert sock.sent == [b"example.com\r\n"]
    assert len(sock.timeouts) == 4
    assert all(0 < t <= 2.5 for t in sock.timeouts)
    assert sock.timeouts == sorted(sock.timeouts, reverse=True)
    assert sock.closed is True
    assert result == "domain: example.com\r\n"


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (TimeoutError("timed out"), "timed out"),
        (socket.gaierror("no host"), "could not be resolved"),
        (OSError(61, "Connection refused"), "Connection refused"),
    ],
)
def test_query_whois_maps_socket_failures_to_provider_error(monkeypatch, error, expected):
    def fake_create_connection(_address, timeout):
        raise error

    monkeypatch.setattr(port43.socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("whois.example", "example.com", 1.0)

    assert excinfo.value.status == "error"
    assert expected in excinfo.value.message


def test_query_whois_maps_mid_read_failure(monkeypatch):
    sock = FakeSocket(error=OSError(54, "Connection reset by peer"))

    def fake_create_connection(_address, timeout):
        return sock

    monkeypatch.setattr(port43.socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("whois.example", "example.com", 1.0)

    assert "Connection reset by peer" in excinfo.value.message
    assert sock.closed is True


@pytest.mark.parametrize(
    "ips",
    [
        ("127.0.0.1",),
        ("10.0.0.5",),
        ("169.254.169.254",),
        ("::1",),
        ("::ffff:127.0.0.1",),
        ("93.184.216.34", "127.0.0.1"),
    ],
)
def test_query_whois_rejects_non_public_resolved_ips(monkeypatch, ips):
    def should_not_connect(_address, timeout):
        raise AssertionError("Must not connect to non-public IP")

    monkeypatch.setattr(port43.socket, "getaddrinfo", fake_addrinfo(*ips))
    monkeypatch.setattr(port43.socket, "create_connection", should_not_connect)

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("evil.example", "example.com", 1.0)

    assert excinfo.value.status == "error"
    assert "non-public address" in excinfo.value.message


def test_query_whois_handles_empty_resolution(monkeypatch):
    monkeypatch.setattr(port43.socket, "getaddrinfo", lambda *_args, **_kwargs: [])
    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("empty.example", "example.com", 1.0)
    assert excinfo.value.status == "error"
    assert "could not be resolved" in excinfo.value.message


def test_query_whois_falls_back_across_public_ips(monkeypatch):
    sock = FakeSocket([b"ok\r\n"])
    attempts: list[tuple[str, int]] = []

    def fake_create_connection(address, timeout):
        attempts.append(address)
        if address[0] == "2606:2800:220:1:248:1893:25c8:1946":
            raise OSError(65, "No route to host")
        return sock

    monkeypatch.setattr(
        port43.socket,
        "getaddrinfo",
        fake_addrinfo("2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"),
    )
    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)

    assert port43.query_whois("whois.example", "example.com", 2.0) == "ok\r\n"
    assert attempts == [
        ("2606:2800:220:1:248:1893:25c8:1946", 43),
        ("93.184.216.34", 43),
    ]


def test_query_whois_enforces_total_deadline_across_reads(monkeypatch):
    now = {"t": 100.0}

    def fake_monotonic() -> float:
        return now["t"]

    class SlowSocket(FakeSocket):
        def recv(self, size: int) -> bytes:
            now["t"] += 0.6
            return b"a"

    monkeypatch.setattr(port43.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(port43.socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    monkeypatch.setattr(port43.socket, "create_connection", lambda _addr, timeout: SlowSocket())

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("slow.example", "example.com", 1.0)

    assert excinfo.value.status == "error"
    assert "timed out" in excinfo.value.message


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("whois.verisign-grs.com", "whois.verisign-grs.com"),
        ("  <whois.example.net>  ", "whois.example.net"),
        ("http://whois.example.org:43/path", "whois.example.org"),
        ("https://WHOIS.EXAMPLE.COM./", "whois.example.com"),
        ("whois.iana.org", ""),
        ("localhost", ""),
        ("registry.local", ""),
        ("1.2.3.4", ""),
        ("bad host", ""),
        ("", ""),
        ("-", ""),
    ],
)
def test_host_from_value_accepts_only_safe_public_hostnames(raw, expected):
    assert port43.host_from_value(raw) == expected
