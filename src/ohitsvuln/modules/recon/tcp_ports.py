"""recon.tcp_ports - probe common TCP ports for open listeners.

Reference: ired.team cheatsheet "Extracting Live IPs from Nmap Scan".
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 8080)


class TcpPorts(Module):
    name = "recon.tcp_ports"
    stage = "recon"
    description = "TCP connect scan of common ports on the target host"
    options = {"ports": "comma-separated override for COMMON_PORTS", "timeout": "seconds, default 2"}

    def run(self, ctx) -> list[Finding]:
        host = urlparse(ctx.target).hostname or ctx.target
        raw = ctx.options.get("ports")
        ports = [int(p) for p in raw.split(",")] if raw else list(COMMON_PORTS)
        timeout = float(ctx.options.get("timeout", 2))
        findings: list[Finding] = []
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    pass
            except OSError:
                continue
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title=f"open port: {port}",
                    evidence=f"host={host} port={port}",
                    data={"port": port},
                )
            )
        if not findings:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="no open common ports",
                    evidence=f"host={host}",
                )
            )
        return findings


REGISTRY.register(TcpPorts())
