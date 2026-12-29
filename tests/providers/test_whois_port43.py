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


def test_query_whois_sends_crlf_query_and_decodes_response(monkeypatch):
    sock = FakeSocket([b"domain: ", b"example.com\x00\r\n"])
    calls: list[tuple[tuple[str, int], float]] = []

    def fake_create_connection(address, timeout):
        calls.append((address, timeout))
        return sock

    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)
    result = port43.query_whois("whois.example", "example.com", 2.5)

    assert calls == [(("whois.example", 43), 2.5)]
    assert sock.sent == [b"example.com\r\n"]
    assert sock.timeouts == [2.5]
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

    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("whois.example", "example.com", 1.0)

    assert excinfo.value.status == "error"
    assert expected in excinfo.value.message


def test_query_whois_maps_mid_read_failure(monkeypatch):
    sock = FakeSocket(error=OSError(54, "Connection reset by peer"))

    def fake_create_connection(_address, timeout):
        return sock

    monkeypatch.setattr(port43.socket, "create_connection", fake_create_connection)

    with pytest.raises(ProviderError) as excinfo:
        port43.query_whois("whois.example", "example.com", 1.0)

    assert "Connection reset by peer" in excinfo.value.message
    assert sock.closed is True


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
