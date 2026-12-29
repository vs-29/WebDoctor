"""The checks. Plain Python with no AI, so the same input gives the same answer."""

from __future__ import annotations

from collections.abc import Callable

from webdoctor.checks.dns import check_dns
from webdoctor.checks.har import analyze_har
from webdoctor.checks.latency import check_latency
from webdoctor.checks.redirects import check_redirects
from webdoctor.checks.tls import check_tls
from webdoctor.models import CheckResult, skipped
from webdoctor.target import parse_target, proxy_configured

__all__ = ["analyze_har", "check_dns", "check_latency", "check_redirects", "check_tls", "run_all"]


def run_all(
    target: str, timeout: float = 10.0, on_start: Callable[[str], None] = lambda name: None
) -> list[CheckResult]:
    """DNS, TLS, redirects and latency, in the order that a request meets them."""
    parsed = parse_target(target)
    on_start("dns")
    dns = check_dns(target, timeout=min(timeout, 5.0))
    results = [dns]
    if dns.status == "fail" and not proxy_configured():
        reason = "Skipped, because the name does not resolve."
        return results + [skipped(c, parsed.url, reason) for c in ("tls", "redirects", "latency")]

    on_start("tls")
    results.append(check_tls(target, timeout=timeout))
    on_start("redirects")
    redirects = check_redirects(target, timeout=timeout)
    results.append(redirects)
    on_start("latency")
    # Time the page people land on. After a loop or an error, time what was asked for.
    landed = redirects.data.get("final_url") if redirects.status != "fail" else None
    results.append(check_latency(landed or parsed.url, timeout=timeout))
    return results
