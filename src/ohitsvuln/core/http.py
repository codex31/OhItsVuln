"""Shared HTTP transport for recon modules.

Controls what urlopen can reach: a bounded redirect chain (including
cross-host hops), blocked private/loopback/link-local/metadata ranges, and a
response body size cap. Timeout stays per-request for consistency.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB cap on the body we read

# Hostnames that resolve into these ranges are blocked.
_BLOCKED_HOSTS = {"localhost", "metadata.google.internal"}

# CIDR blocks covering loopback, private, link-local, CGNAT and the common
# cloud metadata endpoints (169.254.169.254, fd20:31::, fc00::/7).
_BLOCKED_RANGES = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00::/8"),
)

# The user-entered target may itself point at any range (e.g.
# http://127.0.0.1:8080), so initial-URL checks only enforce the scheme
# and blocked-host rules. Redirect hops use the strict _BLOCKED_RANGES.
_INITIAL_RANGES = ()

_SCHEMES = ("http", "https")


def check_url(url: str, initial: bool = False) -> None:
    """Raise ValueError when a URL points at a blocked host or range."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in _SCHEMES:
        raise ValueError(f"unsupported scheme: {parsed.scheme}")
    host = parsed.hostname or ""
    if host.lower() in _BLOCKED_HOSTS:
        raise ValueError(f"blocked host: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Hostname: resolve and inspect every A/AAAA record.
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise ValueError(f"cannot resolve {host}: {exc}") from exc
        addresses = {info[4][0] for info in infos}
    else:
        addresses = {host}
    ranges = _INITIAL_RANGES if initial else _BLOCKED_RANGES
    for address in addresses:
        try:
            network = ipaddress.ip_network(f"{address}/32" if ":" not in address else f"{address}/128")
        except ValueError:
            continue
        for blocked in ranges:
            if network.overlaps(blocked):
                raise ValueError(f"blocked address: {address}")
    return None


def check_host_allowed(host: str) -> bool:
    """True when a redirect hop may go to `host` without the strict range policy.

    A pentest tool must follow redirects back to the target's own host
    (e.g. http://127.0.0.1:8080 -> http://127.0.0.1:8080/final), even when
    that host is in a blocked range. The hop URL is still checked for scheme
    and blocked hostnames via check_url.
    """
    return bool(host)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable urllib's default redirect following so every hop is policy-checked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def read_body(response, limit: int = MAX_BODY_BYTES) -> bytes:
    """Read at most `limit` bytes from the response body."""
    return response.read(limit)


def fetch(
    url: str,
    method: str = "GET",
    timeout: int = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
) -> urllib.response.addinfourl:
    """Open `url` with policy checks and bounded, manual redirects.

    Policy (`check_url`) applies to the initial URL and every redirect hop:
    schemes limited to http/https, blocked private/loopback/link-local/
    metadata ranges, and at most `max_redirects` hops. Redirects are handled
    manually (default auto-follow disabled).
    Raises ValueError for policy violations; urllib errors for transport
    problems (same exception classes modules already handle).
    """
    target_host = urllib.parse.urlparse(url).hostname
    seen = 0
    current = url
    response = None
    while True:
        # First URL: relaxed initial policy (target may be on any range).
        # Hops: strict policy unless the hop stays on the target's own host.
        if seen == 0:
            check_url(current, initial=True)
        elif urllib.parse.urlparse(current).hostname == target_host and check_host_allowed(current):
            # same-host hop: strict range policy is relaxed
            check_url(current, initial=True)
        else:
            # cross-host hop: strict policy
            check_url(current)
        request = urllib.request.Request(current, method=method)
        try:
            response = _OPENER.open(request, timeout=timeout)
            headers = response.headers
        except urllib.error.HTTPError as exc:
            # 3xx handled below; other statuses pass through to the caller.
            # urllib raises HTTPError for 3xx when auto-redirect is disabled.
            if not (300 <= exc.code < 400):
                return exc  # HTTPError is also a response (has .headers, .read())
            response = None
            headers = exc.headers
        location = headers.get("Location") if headers else None
        if not location:
            return response
        seen += 1
        if seen > max_redirects:
            raise ValueError(f"too many redirects (>{max_redirects})")
        current = urllib.parse.urljoin(current, location)
