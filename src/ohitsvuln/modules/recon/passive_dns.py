"""recon.passive_dns - passive DNS sources to uncover IPs behind Cloudflare.

Queries free passive-DNS/CT sources (HackerTarget, subdomain.center, RapidDNS)
for subdomains of the target, resolves them best-effort, and flags any address
not in a Cloudflare range as a possible origin IP.

Reference: ired.team cheatsheet "DNS lookups, Zone Transfers & Brute-Force".
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
from concurrent.futures import ThreadPoolExecutor

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.http import fetch, read_body
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

# Cloudflare published IPv4/IPv6 ranges.
CLOUDFLARE_RANGES = [
    ipaddress.ip_network(n)
    for n in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
]

TIMEOUT = 10
MAX_RESOLVE = 150


def _fetch(url: str) -> str:
    # passive-DNS sources are public HTTPS endpoints; the shared transport
    # enforces the body cap and consistent timeout.
    with fetch(url, timeout=TIMEOUT) as response:
        return read_body(response).decode("utf-8", errors="replace")


def _is_subdomain(name: str, host: str) -> bool:
    """True when `name` is `host` or a subdomain of it (SEC-02).

    Matches the domain-boundary rule: `example.com` is a subdomain of
    `example.com`'s parent only via `name == host or name.endswith("." + host)`.
    Names are normalized: lowercased, stripped of trailing dots.
    """
    name = name.strip().lower().rstrip(".")
    host = host.strip().lower().rstrip(".")
    return name == host or name.endswith("." + host)


def _hackertarget(host: str) -> set[str]:
    body = _fetch(f"https://api.hackertarget.com/hostsearch/?q={host}")
    hosts: set[str] = set()
    for line in body.splitlines():
        name = line.split(",", 1)[0].strip()
        if _is_subdomain(name, host):
            hosts.add(name.lower().rstrip("."))
    return hosts


def _subdomain_center(host: str) -> set[str]:
    """subdomain.center JSON list of known names. Often returns 5k+ junk entries."""
    body = _fetch(f"https://api.subdomain.center/?domain={host}")
    data = json.loads(body)
    return {n.strip().lower().rstrip(".") for n in data if _is_subdomain(n, host)}


def _rapiddns(host: str) -> set[str]:
    """Scrape RapidDNS subdomain table (plain HTML, no key)."""
    body = _fetch(f"https://rapiddns.io/subdomain/{host}?full=1")
    # The RapidDNS table renders each row as <td>name</td><td>host</td>, so
    # the boundary rule (SEC-02) is applied to every captured name before
    # it is joined with the parent host.
    pattern = re.compile(r"<td>([a-z0-9.*-]+)</td>\s*<td>" + re.escape(host) + r"</td>", re.I)
    hosts: set[str] = set()
    for match in pattern.finditer(body):
        name = match.group(1).strip().lower().rstrip(".")
        if "*" in name:
            continue
        if _is_subdomain(name, host):
            hosts.add(name)
    return hosts


def _resolve(name: str) -> set[str]:
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return set()
    return {info[4][0] for info in infos}


def _is_cloudflare(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in CLOUDFLARE_RANGES)


class PassiveDns(Module):
    name = "recon.passive_dns"
    stage = "recon"
    description = "Passive DNS / CT sources to find origin IPs behind Cloudflare"

    def run(self, ctx) -> list[Finding]:
        host = ctx.host.lower()
        sources = {
            "hackertarget": _hackertarget,
            "subdomain.center": _subdomain_center,
            "rapiddns": _rapiddns,
        }
        subdomains: set[str] = set()
        failures: list[str] = []
        for name, fetcher in sources.items():
            try:
                subdomains.update(fetcher(host))
            except (urllib.error.URLError, OSError, ValueError) as exc:
                failures.append(f"{name}: {exc}")

        findings: list[Finding] = []
        for failure in failures:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title=f"source failed: {failure}",
                )
            )

        if not subdomains:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="no passive subdomains found",
                    evidence=f"host={host}",
                )
            )
            return findings

        exposures: dict[str, set[str]] = {}
        names = sorted(subdomains)
        if len(names) > MAX_RESOLVE:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title=f"resolving first {MAX_RESOLVE} of {len(names)} subdomains",
                )
            )
            names = names[:MAX_RESOLVE]
        with ThreadPoolExecutor(max_workers=16) as pool:
            resolved = list(pool.map(_resolve, names))
        for name, addresses in zip(names, resolved):
            for address in sorted(addresses):
                if _is_cloudflare(address):
                    continue
                exposures.setdefault(address, set()).add(name)
        # Non-Cloudflare IPs are *potential* origin exposure, not proof: a
        # non-Cloudflare address can be another CDN, reverse proxy, load
        # balancer or unrelated hosting. Each finding names the source
        # subdomains and carries a confidence based on corroboration.
        for address, source_names in sorted(exposures.items()):
            confidence = "high" if len(source_names) > 1 else "low"
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.MEDIUM,
                    title=f"potential origin exposure: {address} (confidence {confidence})",
                    evidence=f"seen on: {', '.join(sorted(source_names))}",
                    data={
                        "address": address,
                        "subdomains": sorted(source_names),
                        "confidence": confidence,
                    },
                )
            )
        if not exposures:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="no non-cloudflare origin exposure found",
                    evidence=f"subdomains={len(subdomains)}",
                )
            )
        return findings
REGISTRY.register(PassiveDns())
