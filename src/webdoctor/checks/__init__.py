"""The checks. Plain Python with no AI, so the same input gives the same answer."""

from webdoctor.checks.dns import check_dns
from webdoctor.checks.redirects import check_redirects
from webdoctor.checks.tls import check_tls

__all__ = ["check_dns", "check_redirects", "check_tls"]
