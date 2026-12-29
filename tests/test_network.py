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


# --- TLS ---

def test_tls_good_chain(web, authority):
    url = web(lambda *a: (200, {}, b""), authority.context())
    result = checks.check_tls(url, cafile=str(authority.root_file))
    assert result.status == "ok", result.findings
    assert [c["subject"] for c in result.data["chain"]] == ["CN=localhost", "CN=Test Intermediate"]
    assert result.data["chain"][0]["days_left"] == 365


@pytest.mark.parametrize("options, code", [
    ({"end": 5}, "expires_soon"),
    ({"start": -30, "end": -2}, "expired"),
    ({"start": 5}, "not_yet_valid"),
    ({"names": ("other.test",)}, "hostname_mismatch"),
    ({"chain": False}, "incomplete_chain"),
    ({"self_signed": True}, "self_signed"),
])
def test_tls_problems(web, authority, options, code):
    url = web(lambda *a: (200, {}, b""), authority.context(**options))
    result = checks.check_tls(url, cafile=str(authority.root_file))
    assert codes(result) == [code]
    assert result.data["chain"], "the bad chain should still be shown"


def test_tls_on_plain_http_port(web):
    url = web(lambda *a: (200, {}, b"")).replace("http:", "https:")
    assert codes(checks.check_tls(url)) == ["handshake_failed"]


def test_tls_connection_refused():
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    assert codes(checks.check_tls(f"127.0.0.1:{port}")) == ["connect_failed"]


# --- redirects ---

def redirect_site(path, headers, body):
    table = {"/a": "/b", "/b": "/end", "/loop1": "/loop2", "/loop2": "/loop1",
             "/bad": "ftp://x.test/"}
    if path in table:
        return 302, {"Location": table[path]}, b""
    if path.startswith("/grow"):
        return 302, {"Location": path + "x"}, b""
    if path == "/cookie":
        if "seen=1" in headers.get("Cookie", ""):
            return 200, {}, b"ok"
        return 302, {"Location": "/cookie", "Set-Cookie": "seen=1"}, b""
    if path == "/end":
        return 200, {}, b"ok"
    return (500 if path == "/500" else 404), {}, b""


@pytest.mark.parametrize("path, status, expected", [
    ("/a", "ok", []),
    ("/loop1", "fail", ["redirect_loop"]),
    ("/growx", "fail", ["long_chain", "too_many_redirects"]),
    ("/bad", "fail", ["bad_location"]),
    ("/cookie", "ok", []),
    ("/500", "fail", ["server_error"]),
    ("/404", "warn", ["client_error"]),
])
def test_redirects(web, path, status, expected):
    result = checks.check_redirects(web(redirect_site) + path)
    assert result.status == status
    assert sorted(codes(result)) == expected


def test_redirect_hops_are_listed(web):
    result = checks.check_redirects(web(redirect_site) + "/a")
    assert [h["status"] for h in result.data["hops"]] == [302, 302, 200]


def test_redirect_to_untrusted_certificate(web, authority):
    result = checks.check_redirects(web(lambda *a: (200, {}, b""), authority.context()))
    assert codes(result) == ["tls_error"]
