"""
Scan target checks (VND-03 / VND-05).

Scanners connect to whatever host a vendor record names. Without a check, a
user could point them at the backend's own network: the database, other
containers, the cloud metadata server or loopback. Every scanner that opens a
connection to a target goes through this module first.

A target is allowed only when every address it resolves to is globally
routable: loopback, RFC 1918 private, link-local (incl. 169.254.169.254),
CGNAT (100.64/10), multicast, reserved and unspecified addresses are refused,
as are IPv4-mapped IPv6 forms of those.

Self-hosters who deliberately scan their own internal assets can set
``SCAN_ALLOW_PRIVATE_TARGETS=true``. It is off by default.

Limitation: ``safe_get`` checks each hop's host before requesting it, but the
HTTP library resolves the name again when it connects, so a DNS answer that
changes between the two (rebinding) is not caught. The network scanner is not
affected: it connects to the address it checked.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import Any, List, Optional
from urllib.parse import urljoin, urlsplit

MAX_REDIRECTS = 5

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


class UnsafeTargetError(ValueError):
    """The target resolves to an address scanners must not connect to."""


def private_targets_allowed() -> bool:
    return os.getenv("SCAN_ALLOW_PRIVATE_TARGETS", "").strip().lower() == "true"


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            ip = mapped
    return ip.is_global and not ip.is_multicast


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def resolve_public_ips(host: str) -> List[str]:
    """
    Resolve ``host`` and return its addresses, or raise UnsafeTargetError if it
    does not resolve or any address is not public.
    """
    host = (host or "").strip().strip("[]").rstrip(".")
    if not host:
        raise UnsafeTargetError("Empty target")
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise UnsafeTargetError(f"Could not resolve {host}") from exc
    addresses: List[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        raise UnsafeTargetError(f"Could not resolve {host}")
    if not private_targets_allowed():
        blocked = [a for a in addresses if not is_public_ip(a)]
        if blocked:
            raise UnsafeTargetError(
                f"{host} resolves to a non-public address and will not be scanned"
            )
    return addresses


def assert_public_host(host: str) -> None:
    resolve_public_ips(host)


def assert_not_private(host: str) -> None:
    """
    Input-time check for a vendor domain: refuse it if it resolves to a
    non-public address, but allow a name that does not resolve yet (an apex
    with only MX records, a domain being set up). Scan-time checks still apply.
    """
    if private_targets_allowed():
        return
    try:
        infos = socket.getaddrinfo(host.strip().rstrip("."), None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return
    if any(not is_public_ip(info[4][0]) for info in infos):
        raise UnsafeTargetError(f"{host} resolves to a non-public address")


def resolve_public_ipv4(host: str) -> str:
    """First IPv4 address of a host whose addresses are all public."""
    addresses = resolve_public_ips(host)
    for addr in addresses:
        if ":" not in addr:
            return addr
    raise UnsafeTargetError(f"{host} has no IPv4 address")


def normalize_hostname(value: Any) -> str:
    """
    Validate user input that must be a bare DNS host name: no scheme, path,
    port, credentials or IP literal. Returns it lower-cased.
    """
    host = str(value or "").strip().lower().rstrip(".")
    if not host or is_ip_literal(host) or not _HOSTNAME_RE.match(host):
        raise UnsafeTargetError("Enter a host name such as app.example.com")
    labels = host.split(".")
    if all(label.isdigit() for label in labels):
        raise UnsafeTargetError("Enter a host name such as app.example.com")
    return host


def is_within_domain(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    domain = (domain or "").lower().rstrip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


def safe_get(url: str, *, session: Optional[Any] = None, max_redirects: int = MAX_REDIRECTS, **kwargs: Any):
    """
    ``requests.get`` that refuses non-public targets and re-checks each redirect.

    Accepts the usual requests keyword arguments; ``allow_redirects`` is handled
    here. Returns the final response, like ``requests.get`` with redirects on.
    """
    import requests

    follow = kwargs.pop("allow_redirects", True)
    client = session or requests
    current = url
    for _ in range(max_redirects + 1):
        host = urlsplit(current).hostname
        if not host:
            raise UnsafeTargetError(f"No host in {current}")
        assert_public_host(host)
        response = client.get(current, allow_redirects=False, **kwargs)
        location = response.headers.get("Location")
        if not follow or not response.is_redirect or not location:
            return response
        current = urljoin(current, location)
        response.close()
    raise requests.exceptions.TooManyRedirects(f"More than {max_redirects} redirects for {url}")
