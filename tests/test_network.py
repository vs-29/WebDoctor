import socket

import dns.rcode
import pytest

from webdoctor import checks
from webdoctor.target import TargetError, parse_target


def codes(result):
    return [f.code for f in result.findings]


# --- target ---

@pytest.mark.parametrize("text, url", [
    ("example.com", "https://example.com/"),
    ("http://Example.com/a?b=1#c", "http://example.com/a?b=1"),
    ("example.com:8443/x", "https://example.com:8443/x"),
    ("http://[::1]:8080", "http://[::1]:8080/"),
    ("https://bücher.example", "https://xn--bcher-kva.example/"),
])
def test_parse_target(text, url):
    assert parse_target(text).url == url


@pytest.mark.parametrize("text", ["", "ftp://example.com", "a b.com", "http://", "x.com:99999"])
def test_parse_target_rejects(text):
    with pytest.raises(TargetError):
        parse_target(text)


# --- DNS ---

def test_dns_follows_cname(dns_server):
    zone = {("www.site.test", "A"): [("www.site.test.", 60, "CNAME", "edge.test."),
                                     ("edge.test.", 30, "A", "8.8.8.8")]}
    with dns_server(zone) as port:
        result = checks.check_dns("www.site.test", "127.0.0.1", port=port)
    assert result.status == "ok"
    assert result.data["a"] == ["8.8.8.8"]
    assert result.data["cname_chain"] == ["edge.test"]


@pytest.mark.parametrize("answer, code", [
    (dns.rcode.NXDOMAIN, "nxdomain"), (dns.rcode.SERVFAIL, "servfail"), ([], "no_address")])
def test_dns_failures(dns_server, answer, code):
    zone = {("bad.test", "A"): answer, ("bad.test", "AAAA"): answer}
    with dns_server(zone) as port:
        result = checks.check_dns("bad.test", "127.0.0.1", port=port)
    assert result.status == "fail"
    assert codes(result) == [code]


def test_dns_partial_failure_and_private_address(dns_server):
    zone = {("site.test", "A"): [("site.test.", 60, "A", "10.0.0.5")],
            ("site.test", "AAAA"): dns.rcode.SERVFAIL}
    with dns_server(zone) as port:
        result = checks.check_dns("site.test", "127.0.0.1", port=port)
    assert result.status == "warn"
    assert codes(result) == ["servfail", "private_address"]


def test_dns_timeout():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        result = checks.check_dns("x.test", "127.0.0.1", 0.3, port=silent.getsockname()[1])
    assert codes(result) == ["dns_timeout"]


def test_dns_skips_ip():
    assert checks.check_dns("https://127.0.0.1").status == "skip"
