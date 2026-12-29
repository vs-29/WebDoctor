"""TLS: is the certificate chain complete, trusted, in date and for this host?"""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime
from typing import Any

from cryptography import x509

from webdoctor.models import CheckResult, skipped
from webdoctor.target import PROXY_HINT, parse_target, proxy_configured

EXPIRY_WARNING_DAYS = 21

# OpenSSL verify codes: https://docs.openssl.org/master/man3/X509_STORE_CTX_get_error/
NOT_YET_VALID, EXPIRED, SELF_SIGNED = 9, 10, 18
SELF_SIGNED_ROOT, NO_LOCAL_ISSUER, NO_FIRST_ISSUER = 19, 20, 21
HOST_MISMATCH, IP_MISMATCH = 62, 64


def _peer_chain(sock: ssl.SSLSocket) -> list[x509.Certificate]:
    """Certificates exactly as the server sent them, leaf first."""
    if hasattr(sock, "get_unverified_chain"):  # Python 3.13+
        ders = sock.get_unverified_chain()
    else:  # 3.11 and 3.12 have it only on the private object
        ders = [c.public_bytes(2) for c in sock._sslobj.get_unverified_chain() or []]
    return [x509.load_der_x509_certificate(der) for der in ders]


def _describe(cert: x509.Certificate) -> dict[str, Any]:
    now = datetime.now(UTC)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(n) for n in san.get_values_for_type(x509.DNSName)]
        names += [str(n) for n in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "names": names,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_left": (cert.not_valid_after_utc - now).days,
    }


def _handshake(host: str, port: int, timeout: float, context: ssl.SSLContext) -> dict[str, Any]:
    with (
        socket.create_connection((host, port), timeout=timeout) as raw,
        context.wrap_socket(raw, server_hostname=host) as sock,
    ):
        return {
            "version": sock.version(),
            "cipher": (sock.cipher() or [None])[0],
            "chain": [_describe(c) for c in _peer_chain(sock)],
        }


def check_tls(
    target: str, timeout: float = 10.0, cafile: str | None = None
) -> CheckResult:
    parsed = parse_target(target)
    host, port = parsed.host, parsed.port
    if parsed.scheme == "http":
        return skipped("tls", f"{host}:{port}", "The address uses http, so there is no TLS.")

    result = CheckResult("tls", f"{host}:{port}")
    context = ssl.create_default_context()
    if cafile:
        context.load_verify_locations(cafile)

    try:
        info = _handshake(host, port, timeout, context)
        result.data = {"trusted": True, **info}
    except ssl.SSLCertVerificationError as exc:
        # Connect again without verification, only to read the bad chain and explain it.
        # Nothing is sent over this connection.
        inspect = ssl.create_default_context()
        inspect.check_hostname = False
        inspect.verify_mode = ssl.CERT_NONE
        try:
            info = _handshake(host, port, timeout, inspect)
        except OSError:
            info = {"version": None, "cipher": None, "chain": []}
        result.data = {"trusted": False, "verify_error": exc.verify_message, **info}
        _explain_untrusted(result, exc, host)
        result.summary = f"Certificate not trusted: {exc.verify_message}"
        return result
    except ssl.SSLError as exc:
        result.add("fail", "handshake_failed", f"TLS handshake failed: {exc.reason or exc}.",
                   "Check that this port serves HTTPS and that the server supports TLS 1.2 or 1.3.")
        result.summary = "TLS handshake failed"
        return result
    except OSError as exc:
        result.add("fail", "connect_failed", f"Could not connect to {host}:{port}: {exc}.",
                   "Check that the server is running and that a firewall is not blocking the port.")
        if proxy_configured():
            result.add("info", "proxy", PROXY_HINT)
        result.summary = "Could not connect"
        return result

    days = info["chain"][0]["days_left"] if info["chain"] else None
    if days is not None and days < EXPIRY_WARNING_DAYS:
        result.add("warn", "expires_soon", f"The certificate expires in {days} days.",
                   "Renew it now, and check that automatic renewal is working.")
    result.summary = f"Trusted, {info['version']}, {days} days left"
    return result


def _explain_untrusted(
    result: CheckResult, exc: ssl.SSLCertVerificationError, host: str
) -> None:
    chain = result.data["chain"]
    leaf = chain[0] if chain else {}
    code = exc.verify_code
    if code in (EXPIRED, NOT_YET_VALID):
        bad = next(
            (c for c in chain
             if c["days_left"] < 0 or datetime.fromisoformat(c["not_before"]) > datetime.now(UTC)),
            leaf,
        )
        word, date = ("expired", "not_after") if code == EXPIRED else (
            "not valid yet", "not_before")
        result.add("fail", "expired" if code == EXPIRED else "not_yet_valid",
                   f"The certificate {bad.get('subject', '')} is {word} ({bad.get(date, '?')}).",
                   "Renew the certificate and reload the server." if code == EXPIRED
                   else "Check the clock on this machine, then the certificate's start date.")
    elif code in (HOST_MISMATCH, IP_MISMATCH):
        result.add("fail", "hostname_mismatch",
                   f"The certificate is not for {host}. "
                   f"It covers: {', '.join(leaf.get('names', [])) or 'no names'}.",
                   f"Issue a certificate that includes {host}, "
                   "or fix which site the server picks for this name.")
    elif code == SELF_SIGNED:
        result.add("fail", "self_signed", "The server uses a self-signed certificate.",
                   "Use a certificate from a public authority such as Let's Encrypt.")
    elif code == SELF_SIGNED_ROOT:
        result.add("fail", "untrusted_root",
                   "The chain ends in a root certificate that this machine does not trust.",
                   "For a private authority, pass its root with --cafile. "
                   "Otherwise use a public one.")
    elif code in (NO_LOCAL_ISSUER, NO_FIRST_ISSUER):
        issuer = chain[-1]["issuer"] if chain else "unknown"
        result.add("fail", "incomplete_chain",
                   f"The chain cannot be completed. The server sent {len(chain)} certificate(s), "
                   f"and the next issuer is missing or not trusted: {issuer}.",
                   "Most often the server is missing its intermediate certificate. Configure the "
                   "full chain (fullchain.pem). Browsers can hide this problem, "
                   "curl and apps do not.")
    else:
        result.add("fail", "untrusted", f"Certificate check failed: {exc.verify_message}.")
