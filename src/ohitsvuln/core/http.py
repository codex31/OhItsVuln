"""Shared HTTP transport for recon modules.

Controls what urlopen can reach: a bounded redirect chain (including
cross-host hops), blocked private/loopback/link-local/metadata ranges, and a
response body size cap. Timeout stays per-request for consistency.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import threading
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


RESOLVE_TIMEOUT = 5  # per-call bound on resolver lookups (SEC-05)


def _resolve(host: str) -> set[str]:
    """Resolve `host` under a per-call timeout; raises ValueError on failure."""
    result: set[str] = set()
    error: list = []

    def _worker():
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            result.update(info[4][0] for info in infos)
        except Exception as exc:  # noqa: BLE001 - surfaced to caller
            error.append(exc)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    thread.join(RESOLVE_TIMEOUT)
    if thread.is_alive():
        raise ValueError(f"resolver timeout ({RESOLVE_TIMEOUT}s) for {host}")
    if error:
        raise ValueError(f"cannot resolve {host}: {error[0]}")
    if not result:
        raise ValueError(f"cannot resolve {host}: no addresses")
    return result


def _ranges_ok(address: str, ranges) -> bool:
    """True when `address` does not overlap any blocked range."""
    try:
        network = ipaddress.ip_network(f"{address}/32" if ":" not in address else f"{address}/128")
    except ValueError:
        return False
    return all(not network.overlaps(blocked) for blocked in ranges)


def check_url(url: str, initial: bool = False) -> set[str]:
    """Raise ValueError when a URL points at a blocked host or range.

    Returns the resolved address set when the check passes, so callers can
    pin the connection without resolving a second time (SEC-01 TOCTOU).
    Initial URLs relax the range policy so local-scan targets
    (http://127.0.0.1:8080) are allowed; redirect hops use the strict
    `_BLOCKED_RANGES`.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in _SCHEMES:
        raise ValueError(f"unsupported scheme: {parsed.scheme}")
    host = parsed.hostname or ""
    # Blocked hostnames are only enforced for redirect hops: the initial
    # URL is the user's own target, which may legitimately be "localhost".
    if not initial and host.lower() in _BLOCKED_HOSTS:
        raise ValueError(f"blocked host: {host}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Hostname: resolve and inspect every A/AAAA record.
        addresses = _resolve(host)
    else:
        addresses = {host}
    ranges = _INITIAL_RANGES if initial else _BLOCKED_RANGES
    for address in addresses:
        if not _ranges_ok(address, ranges):
            raise ValueError(f"blocked address: {address}")
    return addresses


def _target_local(target_host: str, initial_addresses: set[str]) -> bool:
    """True when the initial target itself resolves into private/loopback.

    A local-scan target (127.0.0.1, 192.168.x) relaxes redirect-hop range
    checks; a public target (example.com) keeps the strict policy so a
    rebinding hop (public -> private) is caught (SEC-01).
    """
    local_ranges = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fd00::/8"),
    )
    for address in initial_addresses:
        if not _ranges_ok(address, local_ranges):
            return True
    return False


def _hop_ranges(target_local: bool) -> tuple:
    """Range policy for a redirect hop.

    A public target's hops are checked strictly (`_BLOCKED_RANGES`), so a
    rebinding hop (public -> private) is caught. A local-scan target's hops
    relax to `_INITIAL_RANGES` (empty): loopback/private destinations are
    legitimate for local pentests, so they must not be blocked.
    """
    return _INITIAL_RANGES if target_local else _BLOCKED_RANGES


def check_redirect(url: str, target_host: str, target_local: bool = False) -> set[str]:
    """Policy-check one redirect hop against the applicable range policy.

    Redirect hops keep the strict range policy unless the initial target is
    itself local (SEC-01): a local-scan target (http://127.0.0.1:8080) must
    be able to redirect within loopback/private, while a public target's
    hops are range-checked strictly so a rebinding hop (public -> private)
    is caught. Hostname equality alone is NOT trusted. Returns the resolved
    addresses so the caller can pin the connection without re-resolving.
    """
    hop_host = urllib.parse.urlparse(url).hostname or ""
    ranges = _hop_ranges(target_local)
    if not target_local and hop_host.lower() in _BLOCKED_HOSTS:
        raise ValueError(f"blocked host: {hop_host}")
    try:
        ipaddress.ip_address(hop_host)
    except ValueError:
        addresses = _resolve(hop_host) if hop_host else set()
    else:
        addresses = {hop_host}
    for address in addresses:
        if not _ranges_ok(address, ranges):
            raise ValueError(f"blocked address: {address}")
    return addresses


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable urllib's default redirect following so every hop is policy-checked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        return None


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Use `_PinnedHTTPSConnection` so the TCP connect pins the inspected IP."""

    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req)


_OPENER = urllib.request.build_opener(_NoRedirect, _PinnedHTTPSHandler)


def read_body(response, limit: int = MAX_BODY_BYTES) -> bytes:
    """Read at most `limit` bytes from the response body."""
    return response.read(limit)


def make_opener(pinned_ip: str | None = None):
    """Build an opener whose TCP connect goes to `pinned_ip`, not the hostname.

    urllib re-resolves hostnames at connect time (check/connect TOCTOU,
    SEC-01). The custom handlers below connect to the address the policy
    check inspected while keeping the original hostname for HTTP Host and
    HTTPS SNI/certificate validation. Pass `None` to use default resolution.
    """

    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self):
            host = pinned_ip or self.host
            port = self.port or 80
            self.sock = socket.create_connection((host, port), self.timeout)

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            host = pinned_ip or self.host
            port = self.port or 443
            self.sock = socket.create_connection((host, port), self.timeout)
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)
            if self._tunnel_host:
                self._tunnel()

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_PinnedHTTPConnection, req)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_PinnedHTTPSConnection, req)

    return urllib.request.build_opener(_NoRedirect, _PinnedHTTPHandler, _PinnedHTTPSHandler)


def pin_connect(url: str, address: str | None = None) -> urllib.request.Request:
    """Build a request with the original hostname in the URL.

    The connection itself is pinned by the opener handlers (see
    `make_opener`), so the URL keeps its hostname for Host/SNI. Pass
    `address` (from check_url/check_redirect) when the caller already
    resolved the host, to avoid a second resolve.
    """
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port
    netloc = f"{host}:{port}" if port else host
    request = urllib.request.Request(
        urllib.parse.ParseResult(
            parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment,
        ).geturl(),
        method="GET",
    )
    if host:
        request.add_header("Host", host)
    return request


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
    target_local = False
    while True:
        # First URL: relaxed initial policy (target may be on any range).
        # Hops: strict range policy unless the initial target is itself local.
        if seen == 0:
            addresses = check_url(current, initial=True)
            target_local = _target_local(target_host, addresses)
        else:
            # every hop: hostname equality is not proof of a safe address;
            # resolve and range-check the hop against the applicable policy (SEC-01)
            addresses = check_redirect(current, target_host, target_local)
        # Connect to the address the policy check inspected (SEC-01: the
        # connect must not re-resolve and land somewhere else). The opener
        # pins the inspected IP; the URL keeps the hostname for Host/SNI.
        pinned_ip = sorted(addresses)[0] if addresses else None
        request = pin_connect(current)
        request.method = method
        try:
            response = make_opener(pinned_ip).open(request, timeout=timeout)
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
