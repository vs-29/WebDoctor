"""HAR: which browser calls failed, and which did CORS block?

A HAR file does not say "blocked by CORS". This module works it out by applying the browser's
own rules (https://fetch.spec.whatwg.org/#cors-check) to the recorded headers.
Each result says whether the headers prove it ("confirmed") or only suggest it ("likely").
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from webdoctor.models import CheckResult
from webdoctor.redact import redact_har

SLOW_MS = 1000
MAX_LISTED = 50
SIMPLE_METHODS = {"GET", "HEAD", "POST"}
SIMPLE_HEADERS = {"accept", "accept-language", "content-language", "content-type", "range"}

# Browser error text, and what it means. The first match wins.
NETWORK_ERRORS = (
    (("NAME_NOT_RESOLVED", "UNKNOWN_HOST"), "The host name does not resolve."),
    (("CERT_", "SSL_", "SEC_ERROR"), "The server's certificate or TLS setup was rejected."),
    (("CONNECTION_REFUSED",), "Nothing is listening at that address."),
    (("TIMED_OUT", "TIMEOUT"), "The server did not answer in time."),
    (("CONNECTION_", "EMPTY_RESPONSE", "NET_RESET", "NET_INTERRUPT"), "The connection was cut."),
    (("BLOCKED_BY_CLIENT",), "A browser extension, such as an ad blocker, stopped the call."),
    (("BLOCKED_BY_RESPONSE", "BLOCKED_BY_ORB"),
     "The browser refused the response because of the server's security headers."),
    (("INTERNET_DISCONNECTED", "OFFLINE"), "The browser was offline."),
)
CANCELLED = ("ERR_ABORTED", "NS_BINDING_ABORTED", "cancelled", "canceled")


class HarError(ValueError):
    """The file is not a usable HAR."""


def load_har(path: str | Path) -> dict[str, Any]:
    try:
        har = json.loads(Path(path).expanduser().read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise HarError(f"Cannot read {path}: {exc.strerror}") from exc
    except ValueError as exc:
        raise HarError(f"{path} is not valid JSON, so it is not a HAR file.") from exc
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise HarError(f"{path} has no log.entries, so it is not a HAR file.")
    return har


def _header_map(message: dict[str, Any]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for header in message.get("headers") or []:
        name, value = str(header.get("name", "")).lower(), str(header.get("value", ""))
        merged[name] = f"{merged[name]}, {value}" if name in merged else value
    return merged


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    default = 443 if parts.scheme == "https" else 80
    suffix = "" if port in (None, default) else f":{port}"
    return f"{parts.scheme}://{parts.hostname}{suffix}"


def _tokens(value: str) -> set[str]:
    return {t.strip().lower() for t in value.split(",") if t.strip()}


class _Call:
    """One HAR entry, with the parts that the rules below need."""

    def __init__(self, entry: dict[str, Any], page_urls: dict[str, str]):
        request, response = entry.get("request") or {}, entry.get("response") or {}
        self.url = str(request.get("url", ""))
        self.method = str(request.get("method", "")).upper()
        self.status = int(response.get("status") or 0)
        self.ms = float(entry.get("time") or 0)
        self.sent = _header_map(request)
        self.received = _header_map(response)
        self.error = str(response.get("_error") or response.get("_failureText") or "")
        self.kind = str(entry.get("_resourceType") or "").lower()
        self.has_cookies = bool(self.sent.get("cookie") or request.get("cookies"))
        page = page_urls.get(str(entry.get("pageref", "")), "")
        self.page_origin = (
            _origin(self.sent.get("origin", ""))
            or _origin(self.sent.get("referer", ""))
            or _origin(page)
        )

    @property
    def no_response(self) -> bool:
        return self.status <= 0

    @property
    def cancelled(self) -> bool:
        return self.no_response and any(c in self.error for c in CANCELLED)

    @property
    def is_preflight(self) -> bool:
        return self.method == "OPTIONS" and "access-control-request-method" in self.sent

    @property
    def uses_cors(self) -> bool:
        """Cross-origin, and of a type where the browser applies the CORS check."""
        if not self.page_origin or _origin(self.url) in ("", self.page_origin):
            return False
        if self.is_preflight:
            return True
        mode = self.sent.get("sec-fetch-mode", "").lower()
        if mode:
            return mode == "cors"
        if self.kind:
            return self.kind in ("fetch", "xhr")
        return "origin" in self.sent

    def describe(self) -> dict[str, Any]:
        return {"method": self.method, "url": self.url, "status": self.status}


def _origin_problem(call: _Call) -> tuple[str, str] | None:
    allowed = call.received.get("access-control-allow-origin")
    fix = f"Send 'Access-Control-Allow-Origin: {call.page_origin}' from {_origin(call.url)}."
    if allowed is None:
        return "The response has no Access-Control-Allow-Origin header.", fix
    if "," in allowed:
        return ("Access-Control-Allow-Origin is sent more than once, and only one is allowed.",
                "Set the header in one place, either the app or the proxy.")
    if allowed == "*":
        if call.has_cookies and not call.is_preflight:
            return ("Access-Control-Allow-Origin is '*', which is not allowed "
                    "when cookies are sent.",
                    fix[:-1] + " and 'Access-Control-Allow-Credentials: true'.")
        return None
    if allowed.rstrip("/").lower() != call.page_origin.lower() or allowed.endswith("/"):
        return (f"The server allows '{allowed}', but the page is on {call.page_origin}.", fix)
    return None


def _preflight_problem(call: _Call) -> tuple[str, str] | None:
    if not 200 <= call.status < 300:
        return (f"The preflight OPTIONS request got {call.status}, and it must get a 2xx.",
                "Let OPTIONS requests through without a login, and answer them with 204.")
    if problem := _origin_problem(call):
        return problem
    method = call.sent["access-control-request-method"].upper()
    methods = _tokens(call.received.get("access-control-allow-methods", ""))
    if method not in SIMPLE_METHODS and method.lower() not in methods and "*" not in methods:
        return (f"The preflight does not allow the {method} method.",
                f"Add {method} to Access-Control-Allow-Methods.")
    allowed = _tokens(call.received.get("access-control-allow-headers", ""))
    asked = _tokens(call.sent.get("access-control-request-headers", ""))
    # '*' never covers Authorization.
    missing = {h for h in asked - allowed if "*" not in allowed or h == "authorization"}
    if missing:
        names = ", ".join(sorted(missing))
        return (f"The preflight does not allow these request headers: {names}.",
                f"Add {names} to Access-Control-Allow-Headers.")
    return None


def _cors_verdict(call: _Call) -> dict[str, Any] | None:
    if not call.uses_cors or call.cancelled:
        return None
    if call.no_response:
        # Chrome reports a CORS block as a bare ERR_FAILED. Other errors have another cause.
        generic = call.error in ("", "net::ERR_FAILED")
        if not generic:
            return None
        problem = _origin_problem(call) if call.received else None
        cause, fix = problem or (
            "The browser hid the response of a cross-origin call, which is how "
            "a CORS block looks in a HAR file.",
            f"Check that {_origin(call.url)} sends "
            f"'Access-Control-Allow-Origin: {call.page_origin}'.")
        confidence = "confirmed" if problem else "likely"
    else:
        if not call.received:  # some tools export no headers, so there is nothing to judge
            return None
        problem = _preflight_problem(call) if call.is_preflight else _origin_problem(call)
        if not problem:
            return None
        cause, fix = problem
        confidence = "confirmed"
        if call.status >= 400 and not call.is_preflight:
            cause += (f" The server also answered {call.status}, so error pages may just "
                      "be missing the header.")
            fix = f"Fix the {call.status} first. " + fix
    return {**call.describe(), "page_origin": call.page_origin, "cause": cause, "fix": fix,
            "confidence": confidence}


def _network_reason(call: _Call) -> str:
    for needles, reason in NETWORK_ERRORS:
        if any(n in call.error.upper() for n in needles):
            return reason
    if call.page_origin.startswith("https:") and call.url.startswith("http:"):
        return "An https page called a plain http address, which browsers block (mixed content)."
    return "The browser got no response."


def analyze_har(path: str | Path, redact: bool = False) -> CheckResult:
    """Find failed, CORS-blocked and slow calls. Set `redact` for anything a model will see."""
    har = load_har(path)
    if redact:
        har = redact_har(har)
    log = har["log"]
    page_urls = {str(p.get("id", "")): str(p.get("title", "")) for p in log.get("pages") or []}
    calls = [_Call(e, page_urls) for e in log["entries"]]

    blocked = [(c, v) for c in calls if (v := _cors_verdict(c))]
    # The browser never sends a call whose preflight failed, so report that pair once.
    bad_preflights = {c.url for c, _ in blocked if c.is_preflight}
    blocked = [(c, v) for c, v in blocked
               if c.is_preflight or c.url not in bad_preflights or not c.no_response]
    cors = [v for _, v in blocked]
    explained = {id(c) for c, _ in blocked}

    failed, cancelled = [], 0
    for call in calls:
        if call.cancelled:
            cancelled += 1
        elif call.no_response:
            if id(call) in explained or (call.uses_cors and call.url in bad_preflights):
                continue
            failed.append({**call.describe(), "reason": _network_reason(call),
                           "error": call.error})
        elif call.status >= 400 and not (call.is_preflight and id(call) in explained):
            failed.append({**call.describe(), "reason": f"The server answered {call.status}.",
                           "error": call.error})
    slow = sorted((c for c in calls if c.ms > SLOW_MS), key=lambda c: -c.ms)

    result = CheckResult("har", Path(path).name)
    result.data = {
        "requests": len(calls),
        "counts": {"failed": len(failed), "cors_blocked": len(cors), "slow": len(slow),
                   "cancelled": cancelled},
        "failed": failed[:MAX_LISTED],
        "cors_blocked": cors[:MAX_LISTED],
        "slow": [{**c.describe(), "ms": round(c.ms)} for c in slow[:MAX_LISTED]],
    }
    if cors:
        result.add("fail", "cors_blocked", f"{len(cors)} call(s) blocked by CORS. "
                   f"First: {cors[0]['cause']}", cors[0]["fix"])
    if failed:
        first = failed[0]
        result.add("fail", "failed_calls", f"{len(failed)} call(s) failed. First: "
                   f"{first['method']} {first['url']}: {first['reason']}")
    if slow:
        result.add("warn", "slow_calls",
                   f"{len(slow)} call(s) took over {SLOW_MS / 1000:g} s. "
                   f"Slowest: {slow[0].method} {slow[0].url} ({slow[0].ms:.0f} ms).")
    if not calls:
        result.add("warn", "empty", "The file has no requests.",
                   "Open the Network tab before loading the page, then export again.")
    result.summary = (f"{len(calls)} requests: {len(failed)} failed, {len(cors)} blocked by CORS, "
                      f"{len(slow)} slow")
    return result
