"""recon.dns - resolve a host to IP addresses.

Reference: ired.team cheatsheet "DNS lookups, Zone Transfers & Brute-Force".
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY


class Dns(Module):
    name = "recon.dns"
    stage = "recon"
    description = "Resolve target host to IPv4/IPv6 addresses"

    def run(self, ctx) -> list[Finding]:
        host = urlparse(ctx.target).hostname or ctx.target
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as exc:
            return [
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="dns resolution failed",
                    evidence=str(exc),
                )
            ]
        addresses = sorted({info[4][0] for info in infos})
        return [
            Finding(
                module=self.name,
                target=ctx.target,
                severity=Severity.INFO,
                title=f"resolved: {address}",
                evidence=f"host={host}",
                data={"address": address},
            )
            for address in addresses
        ]


REGISTRY.register(Dns())
