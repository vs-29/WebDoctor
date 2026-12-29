"""Turn what a person types (`example.com`, `https://x.io:8443/a`) into its parts."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from urllib.parse import urlsplit


class TargetError(ValueError):
    """The target is not something WebDoctor can check."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str  # includes the query string
    scheme_given: bool

    @property
    def is_ip(self) -> bool:
        return is_ip(self.host)

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}{self.path}"


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_target(text: str) -> Target:
    text = text.strip()
    scheme_given = "://" in text
    try:
        parts = urlsplit(text if scheme_given else f"https://{text}")
        host, port = parts.hostname, parts.port
    except ValueError as exc:
        raise TargetError(f"'{text}' is not a valid address: {exc}") from exc
    if parts.scheme not in ("http", "https"):
        raise TargetError(f"Only http and https addresses are supported, not '{parts.scheme}'.")
    if not host or any(c.isspace() for c in text):
        raise TargetError(f"'{text}' is not a valid address.")
    if not is_ip(host):
        try:
            host = host.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError(f"'{host}' is not a valid host name.") from exc
    path = parts.path or "/"
    if parts.query:
        path += f"?{parts.query}"
    return Target(
        scheme=parts.scheme,
        host=host,
        port=port or (443 if parts.scheme == "https" else 80),
        path=path,
        scheme_given=scheme_given,
    )


def proxy_configured() -> bool:
    names = ("https_proxy", "http_proxy", "all_proxy")
    return any(os.environ.get(n) or os.environ.get(n.upper()) for n in names)


PROXY_HINT = (
    "This machine is set up to use a proxy, but this check connects directly. "
    "The failure may be your network blocking direct access, not the site."
)
