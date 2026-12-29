"""Latency: which phase of a request takes the time?"""

from __future__ import annotations

import http.client
import socket
import ssl
import statistics
import time

from webdoctor.checks.redirects import USER_AGENT
from webdoctor.models import CheckResult
from webdoctor.target import PROXY_HINT, Target, parse_target, proxy_configured

# web.dev/articles/ttfb: up to 0.8 s is good, above 1.8 s is poor.
SLOW_TTFB_MS, POOR_TTFB_MS = 800, 1800
MAX_BODY = 5_000_000
PHASES = ("dns", "connect", "tls", "wait", "download")
ADVICE = {
    "dns": "Name lookup is the slow part. Try a faster DNS provider or a longer TTL.",
    "connect": "The network path is the slow part. A CDN or a closer region helps.",
    "tls": "The TLS handshake is the slow part. Enable TLS 1.3 and check the server's load.",
    "wait": "The server is the slow part. Look at slow queries, cold starts and missing caching.",
    "download": "The download is the slow part. Compress the response or make it smaller.",
}


def _connect(host: str, port: int, timeout: float) -> tuple[socket.socket, float, float]:
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    dns_ms = (time.perf_counter() - t0) * 1000
    error: OSError | None = None
    for family, kind, proto, _, address in infos:
        sock = socket.socket(family, kind, proto)
        sock.settimeout(timeout)
        t1 = time.perf_counter()
        try:
            sock.connect(address)
            return sock, dns_ms, (time.perf_counter() - t1) * 1000
        except OSError as exc:
            sock.close()
            error = exc
    raise error or OSError("no address to connect to")


def _sample(target: Target, timeout: float) -> dict[str, float]:
    sock, dns_ms, connect_ms = _connect(target.host, target.port, timeout)
    with sock:
        tls_ms = 0.0
        if target.scheme == "https":
            # Timing only. The TLS check judges the certificate, and a bad one should not
            # stop the measurement. No credentials are sent.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            t = time.perf_counter()
            sock = context.wrap_socket(sock, server_hostname=target.host)
            tls_ms = (time.perf_counter() - t) * 1000
        with sock:
            conn = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
            conn.sock = sock
            t = time.perf_counter()
            conn.request("GET", target.path, headers={
                "Host": target.netloc, "User-Agent": USER_AGENT, "Connection": "close"})
            response = conn.getresponse()
            wait_ms = (time.perf_counter() - t) * 1000
            t = time.perf_counter()
            size = len(response.read(MAX_BODY))
            download_ms = (time.perf_counter() - t) * 1000
    sample = {"dns": dns_ms, "connect": connect_ms, "tls": tls_ms, "wait": wait_ms,
              "download": download_ms}
    sample["ttfb"] = dns_ms + connect_ms + tls_ms + wait_ms
    sample["total"] = sample["ttfb"] + download_ms
    return {k: round(v, 1) for k, v in sample.items()} | {"status": response.status, "bytes": size}


def check_latency(target: str, samples: int = 3, timeout: float = 10.0) -> CheckResult:
    parsed = parse_target(target)
    samples = max(1, min(samples, 20))
    result = CheckResult("latency", parsed.url)
    runs: list[dict[str, float]] = []
    errors: list[str] = []
    for _ in range(samples):
        try:
            runs.append(_sample(parsed, timeout))
        except (OSError, http.client.HTTPException) as exc:
            errors.append(str(exc) or type(exc).__name__)

    if not runs:
        result.add("fail", "no_response", f"No request succeeded: {errors[0]}.",
                   "Check the DNS and TLS results first.")
        if proxy_configured():
            result.add("info", "proxy", PROXY_HINT)
        result.summary = "No response"
        return result

    median = {k: round(statistics.median(r[k] for r in runs), 1)
              for k in (*PHASES, "ttfb", "total")}
    result.data = {"samples": runs, "median_ms": median, "errors": errors}
    if errors:
        result.add("warn", "flaky", f"{len(errors)} of {samples} requests failed: {errors[0]}.",
                   "The site works only some of the time. Check each server behind the balancer.")
    slowest = max(PHASES, key=lambda p: median[p])
    if median["ttfb"] > SLOW_TTFB_MS:
        word = "very slow" if median["ttfb"] > POOR_TTFB_MS else "slow"
        slowest = max(PHASES[:-1], key=lambda p: median[p])
        result.add("warn", "slow_ttfb",
                   f"The first byte is {word}: {median['ttfb']:.0f} ms (good is under "
                   f"{SLOW_TTFB_MS} ms).", ADVICE[slowest])
    elif median["total"] > 3000:
        result.add("warn", "slow_total", f"The full response takes {median['total']:.0f} ms.",
                   ADVICE[slowest])
    result.data["slowest_phase"] = slowest
    result.summary = (f"First byte {median['ttfb']:.0f} ms, total {median['total']:.0f} ms "
                      f"(median of {len(runs)})")
    return result
