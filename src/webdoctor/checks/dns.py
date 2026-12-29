"""DNS: does the name resolve, and to what?"""

from __future__ import annotations

import ipaddress
import socket

import dns.exception
import dns.resolver

from webdoctor.models import CheckResult, skipped
from webdoctor.target import PROXY_HINT, parse_target, proxy_configured


def _system_addresses(host: str) -> list[str]:
    """Addresses the operating system finds, which includes the hosts file."""
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except OSError:
        return []


def check_dns(
    target: str, nameserver: str | None = None, timeout: float = 5.0, port: int = 53
) -> CheckResult:
    parsed = parse_target(target)
    host = parsed.host
    if parsed.is_ip:
        return skipped("dns", host, "The target is an IP address, so there is no name to look up.")

    result = CheckResult("dns", host)
    try:
        resolver = dns.resolver.Resolver(configure=nameserver is None)
    except dns.resolver.NoResolverConfiguration:
        result.add("fail", "no_resolver", "This machine has no DNS server configured.",
                   "Pass one with --nameserver, for example --nameserver 1.1.1.1.")
        result.summary = "No DNS server to ask"
        return result
    if nameserver:
        resolver.nameservers = [nameserver]
        resolver.port = port
    resolver.lifetime = timeout
    # Windows can list servers from networks that are no longer connected, and those never answer.
    # Share the time, so that every server gets a turn.
    nameservers = [str(n) for n in resolver.nameservers]
    resolver.timeout = min(resolver.timeout, timeout / max(1, len(nameservers)))

    records: dict[str, list[str]] = {}
    cname_chain: list[str] = []
    ttl: int | None = None
    error: tuple[str, str, str] | None = None

    for rtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, rtype, search=False)
            records[rtype] = [r.to_text() for r in answer]
            # Ask the server that answered first next time.
            resolver.nameservers = sorted(nameservers, key=lambda n: n != answer.nameserver)
            ttl = answer.rrset.ttl if ttl is None else min(ttl, answer.rrset.ttl)
            cname_chain = [
                rr.target.to_text(omit_final_dot=True)
                for rrset in answer.chaining_result.cnames
                for rr in rrset
            ]
        except dns.resolver.NoAnswer:
            records[rtype] = []
        except dns.resolver.NXDOMAIN:
            error = ("nxdomain", f"The name {host} does not exist in DNS.",
                     "Check the spelling, that the domain has not expired, "
                     "and that the record was created.")
            break
        except dns.resolver.NoNameservers:
            error = ("servfail", f"DNS servers could not answer for {host} (SERVFAIL or refused).",
                     "Check that the domain's name servers are running "
                     "and that its DNSSEC records are valid.")
        except dns.exception.Timeout:
            error = ("dns_timeout", f"No DNS answer for {host} within {timeout:g}s.",
                     "Try another DNS server with --nameserver 1.1.1.1.")
        except dns.exception.DNSException as exc:
            error = ("dns_error", f"DNS lookup failed: {exc}", "")

    addresses = records.get("A", []) + records.get("AAAA", [])
    result.data = {
        "a": records.get("A", []),
        "aaaa": records.get("AAAA", []),
        "cname_chain": cname_chain,
        "ttl": ttl,
        "nameservers": nameservers,
    }

    if addresses:
        if error:  # one record type worked and the other did not
            result.add("warn", error[0], f"Partial DNS failure. {error[1]}", error[2])
        private = [a for a in addresses if not ipaddress.ip_address(a).is_global]
        if private:
            result.add("warn", "private_address",
                       f"{host} points to a non-public address: {', '.join(private)}.",
                       "Fine for an internal site. A public site needs a public address.")
        result.summary = f"Resolves to {', '.join(addresses)}"
        return result

    local = _system_addresses(host) if nameserver is None else []
    if local:
        result.data["system_addresses"] = local
        if error and error[0] != "nxdomain":  # the lookup failed, so DNS may still have the name
            result.add("warn", error[0], f"This machine resolves {host} to {', '.join(local)}, "
                       f"but the DNS lookup failed. {error[1]}", error[2])
            result.summary = f"DNS lookup failed, but this machine finds {', '.join(local)}"
            return result
        result.add("info", "local_only",
                   f"{host} is not in DNS, but this machine resolves it to {', '.join(local)} "
                   "(hosts file or local network).")
        result.summary = f"Resolves on this machine only, to {', '.join(local)}"
        return result

    code, message, fix = error or (
        "no_address", f"{host} exists in DNS but has no A or AAAA record.",
        "Add an A record (IPv4) or an AAAA record (IPv6) for this name.")
    result.add("fail", code, message, fix)
    if proxy_configured():
        result.add("info", "proxy", PROXY_HINT)
    result.summary = "Does not resolve"
    return result
