"""Redirects: where does the address really end up?"""

from __future__ import annotations

import time
from urllib.parse import urlsplit

import httpx

from webdoctor import __version__
from webdoctor.models import CheckResult
from webdoctor.target import parse_target

MAX_HOPS = 10
USER_AGENT = f"WebDoctor/{__version__}"


def check_redirects(target: str, timeout: float = 10.0) -> CheckResult:
    parsed = parse_target(target)
    # With no scheme typed, start at http to see whether the site upgrades to https.
    start = parsed.url
    if not parsed.scheme_given and parsed.port == 443:
        start = f"http://{parsed.netloc}{parsed.path}"
    result = CheckResult("redirects", start)
    with httpx.Client(timeout=timeout, headers={"User-Agent": USER_AGENT}) as client:
        try:
            hops = _follow(client, start, result)
        except httpx.TransportError as exc:
            if start == parsed.url:
                _add_failure(result, exc)
                return result
            result.add("info", "no_http", "Nothing answers on plain http, so https was used.")
            try:
                hops = _follow(client, parsed.url, result)
            except httpx.TransportError as second:
                _add_failure(result, second)
                return result

    final = hops[-1]
    result.data = {"hops": hops, "final_url": final["url"], "final_status": final["status"]}

    for before, after in zip(hops, hops[1:], strict=False):
        if before["url"].startswith("https:") and after["url"].startswith("http:"):
            result.add("warn", "downgrade", f"{before['url']} redirects from https to plain http.",
                       "Change the redirect so that it goes to an https address.")
    if len(hops) > 4:
        result.add("warn", "long_chain", f"{len(hops) - 1} redirects before the page loads.",
                   "Point the first redirect straight at the final address.")
    if not parsed.scheme_given and final["url"].startswith("http:") and final["status"] < 400:
        result.add("warn", "no_https_upgrade", "The site answers over plain http with no redirect "
                   "to https.", "Redirect all http requests to https.")
    if final["status"] >= 500:
        result.add("fail", "server_error", f"The server answered {final['status']}.",
                   "The network path works, so look at the server's own logs.")
    elif final["status"] >= 400:
        # 401/403/404/429 prove that the server works, and may be right for this address.
        result.add("warn", "client_error", f"The server answered {final['status']}.",
                   "Check the path, the login, and any bot or rate limits.")
    if not result.summary:
        result.summary = f"{final['status']} after {len(hops) - 1} redirect(s) at {final['url']}"
    return result


def _follow(client: httpx.Client, url: str, result: CheckResult) -> list[dict]:
    hops: list[dict] = []
    seen: set[tuple] = set()
    while True:
        # A site may redirect to the same address once after setting a cookie, which is no loop.
        state = (url, tuple(sorted((c.name, c.value or "") for c in client.cookies.jar)))
        if state in seen:
            result.add("fail", "redirect_loop", f"Redirect loop: {url} comes back to itself.",
                       "Often the server and a proxy or CDN disagree on http or https. "
                       "Make one of them own the redirect.")
            result.summary = "Redirect loop"
            return hops
        if len(hops) > MAX_HOPS:
            result.add("fail", "too_many_redirects", f"More than {MAX_HOPS} redirects.",
                       "Look for rules that keep adding to the address.")
            result.summary = "Too many redirects"
            return hops
        seen.add(state)
        started = time.perf_counter()
        with client.stream("GET", url) as response:
            hop = {"url": url, "status": response.status_code,
                   "ms": round((time.perf_counter() - started) * 1000, 1)}
            location = response.headers.get("location")
        hops.append(hop)
        if hop["status"] not in (301, 302, 303, 307, 308) or not location:
            return hops
        hop["location"] = location
        try:
            next_url = str(httpx.URL(url).join(location))
            valid = urlsplit(next_url).scheme in ("http", "https") and urlsplit(next_url).hostname
        except (httpx.InvalidURL, ValueError):
            valid = False
        if not valid:
            result.add("fail", "bad_location",
                       f"{url} redirects to an unusable address: {location}")
            result.summary = "Broken redirect"
            return hops
        url = next_url


def _add_failure(result: CheckResult, exc: httpx.TransportError) -> None:
    if isinstance(exc, httpx.TimeoutException):
        result.add("fail", "timeout", "The server did not answer in time.",
                   "Check whether the server is overloaded or a firewall drops the traffic.")
    elif "CERTIFICATE_VERIFY_FAILED" in str(exc):
        result.add("fail", "tls_error", "The request stopped at an untrusted certificate.",
                   "See the TLS check for the cause.")
    else:
        result.add("fail", "request_failed", f"The request failed: {exc or type(exc).__name__}.")
    result.summary = "No response"
