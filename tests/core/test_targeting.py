import pytest

from threatlens.core.targeting import TargetError, parse_target


@pytest.mark.parametrize(
    ("raw", "value", "kind", "version"),
    [
        ("8.8.8.8", "8.8.8.8", "ip", 4),
        (" 1.1.1.1 ", "1.1.1.1", "ip", 4),
        ("2001:4860:4860::8888", "2001:4860:4860::8888", "ip", 6),
        ("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111", "ip", 6),
        ("[2606:4700:4700::1111]", "2606:4700:4700::1111", "ip", 6),
        ("8[.]8[.]8[.]8", "8.8.8.8", "ip", 4),
        ("8(.)8(.)4(.)4", "8.8.4.4", "ip", 4),
        ("https://8.8.8.8:443/dns-query", "8.8.8.8", "ip", 4),
        ("http://[2001:4860:4860::8888]/", "2001:4860:4860::8888", "ip", 6),
        ("1.1.1.1:8080", "1.1.1.1", "ip", 4),
        ("example.com", "example.com", "domain", None),
        ("EXAMPLE.COM.", "example.com", "domain", None),
        ("https://Example.COM/path?x=1#frag", "example.com", "domain", None),
        ("example.com/path", "example.com", "domain", None),
        ("example.com:8443", "example.com", "domain", None),
        ("hxxps://evil[.]example[.]com/login", "evil.example.com", "domain", None),
        ("hxxp[:]//evil[.]example[.]com/a", "evil.example.com", "domain", None),
        ("https://user:pass@login.example.org:8443/a", "login.example.org", "domain", None),
        ("sub-domain.example.co.uk", "sub-domain.example.co.uk", "domain", None),
        ("bücher.example", "xn--bcher-kva.example", "domain", None),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai", "domain", None),
        ("xn--bcher-kva.example", "xn--bcher-kva.example", "domain", None),
    ],
)
def test_parse_target_accepts_and_normalises(raw, value, kind, version):
    target = parse_target(raw)
    assert target.value == value
    assert target.kind == kind
    assert target.ip_version == version
    assert target.input == raw.strip()


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "intranet",
        "not a target",
        "user@example.com",
        "999.999.999.999",
        "256.1.1.1",
        "*.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "double..dot.example.com",
        "under_score.example.com",
        "example.c",
        "example.123",
        "http://",
        "https:///only-a-path",
        "ftp://example.com/file",
        "example.com:99999",
        "example.com:abc",
        "a" * 64 + ".com",
        "http://exa mple.com/",
        "fe80::1%lo0",
        "example.com\nmalicious",
    ],
)
def test_parse_target_rejects_bad_input(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_label_and_to_dict():
    ip = parse_target("2606:4700:4700::1111")
    assert ip.label == "IPv6 address"
    assert ip.is_ip and not ip.is_domain
    assert ip.to_dict() == {
        "input": "2606:4700:4700::1111",
        "value": "2606:4700:4700::1111",
        "type": "ip",
        "ip_version": 6,
    }
    domain = parse_target("hxxp://Example[.]com")
    assert domain.label == "Domain"
    assert domain.is_domain
    assert domain.to_dict()["input"] == "hxxp://Example[.]com"
