"""Remove secrets before data leaves the machine.

HAR files hold cookies, login tokens and personal data. `redact_har` builds a new file from
a short list of safe fields, so a field this code has never seen is dropped, not leaked.
Everything that goes to an AI model passes through this module first.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

MASK = "REDACTED"

# Only these headers keep their value. Any other header keeps its name alone.
SAFE_HEADERS = {
    "accept", "accept-encoding", "allow", "cache-control", "content-encoding", "content-length",
    "content-type", "date", "retry-after", "server", "vary",
    "access-control-allow-credentials", "access-control-allow-headers",
    "access-control-allow-methods", "access-control-allow-origin",
    "access-control-expose-headers", "access-control-max-age",
    "access-control-request-headers", "access-control-request-method",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
}
URL_HEADERS = {"location", "origin", "referer"}
STATIC_FILE = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|html?)$")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?")
_AUTH = re.compile(r"\b(Bearer|Basic)\s+[\w.~+/=-]+", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
_QUERY = re.compile(r"([?&;][^=&\s\"'<>#]{1,80})=[^&\s\"'<>#]+")
_NAMED = re.compile(
    r"\b([\w-]*(?:token|secret|password|passwd|api[_-]?key|session)[\w-]*\s*[=:]\s*)[^\s&,;\"']+",
    re.I,
)


def _looks_secret(segment: str) -> bool:
    text = unquote(segment)
    if _EMAIL.search(text) or _JWT.search(text):
        return True
    return len(text) >= 20 and any(c.isdigit() for c in text) and not STATIC_FILE.search(text)


def redact_url(url: str) -> str:
    """Keep the host, path and parameter names. Drop logins, values and the fragment."""
    if url.startswith(("data:", "blob:")):
        return url.split(":", 1)[0] + f":{MASK}"
    try:
        parts = urlsplit(url)
        host = parts.netloc.rpartition("@")[2]
    except ValueError:
        return MASK
    path = "/".join(MASK if _looks_secret(s) else s for s in parts.path.split("/"))
    query = []
    for pair in filter(None, parts.query.split("&")):
        name, has_value, _ = pair.partition("=")
        name = MASK if _looks_secret(name) else name
        query.append(f"{name}={MASK}" if has_value else name)
    return urlunsplit((parts.scheme, host, path, "&".join(query), ""))


def scrub_text(text: str) -> str:
    """Mask secrets inside free text, such as an error message."""
    text = _URL.sub(lambda m: redact_url(m.group()), text)
    text = _AUTH.sub(rf"\1 {MASK}", text)
    text = _QUERY.sub(rf"\1={MASK}", text)
    text = _NAMED.sub(rf"\g<1>{MASK}", text)
    return _EMAIL.sub(MASK, _JWT.sub(MASK, text))


def scrub(value: Any) -> Any:
    """Apply `scrub_text` to every string inside a check result."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [scrub(v) for v in value]
    return value


def _headers(headers: Any) -> list[dict[str, str]]:
    safe = []
    for header in headers if isinstance(headers, list) else []:
        name = str(header.get("name", ""))
        value, key = str(header.get("value", "")), name.lower()
        if key in URL_HEADERS:
            value = redact_url(value)
        elif key in SAFE_HEADERS:
            value = scrub_text(value)
        else:
            value = MASK
        safe.append({"name": name, "value": value})
    return safe


def redact_har(har: dict[str, Any]) -> dict[str, Any]:
    """A new HAR with no cookies, bodies, logins, tokens or query values."""
    log = har.get("log") or {}
    pages = []
    for page in log.get("pages") or []:
        title = str(page.get("title", ""))
        pages.append({
            "startedDateTime": page.get("startedDateTime", ""),
            "id": page.get("id", ""),
            # Browsers put either the address or the page's own title here.
            "title": redact_url(title) if title.startswith(("http://", "https://")) else MASK,
            "pageTimings": {},
        })
    entries = []
    for entry in log.get("entries") or []:
        request, response = entry.get("request") or {}, entry.get("response") or {}
        content = response.get("content") or {}
        clean = {
            "startedDateTime": entry.get("startedDateTime", ""),
            "time": entry.get("time", 0),
            "request": {
                "method": request.get("method", ""),
                "url": redact_url(str(request.get("url", ""))),
                "httpVersion": request.get("httpVersion", ""),
                "headers": _headers(request.get("headers")),
                "queryString": [], "cookies": [], "headersSize": -1, "bodySize": -1,
            },
            "response": {
                "status": response.get("status", 0),
                "statusText": scrub_text(str(response.get("statusText", ""))),
                "httpVersion": response.get("httpVersion", ""),
                "headers": _headers(response.get("headers")),
                "cookies": [],
                "content": {"size": content.get("size", 0),
                            "mimeType": content.get("mimeType", "")},
                "redirectURL": redact_url(str(response.get("redirectURL") or "")),
                "headersSize": -1, "bodySize": -1,
            },
            "cache": {},
            "timings": entry.get("timings") or {},
        }
        for key in ("_error", "_failureText"):
            if response.get(key):
                clean["response"][key] = scrub_text(str(response[key]))
        for key in ("pageref", "_resourceType"):
            if entry.get(key):
                clean[key] = str(entry[key])
        entries.append(clean)
    return {"log": {
        "version": log.get("version", "1.2"),
        "creator": {"name": "webdoctor redact", "version": "1"},
        "pages": pages,
        "entries": entries,
    }}
