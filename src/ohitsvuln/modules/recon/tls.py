"""recon.tls - inspect TLS certificate and protocol on HTTPS targets.

Reference: ired.team cheatsheet "Banner Grabbing".
"""

from __future__ import annotations

import socket
import ssl
from urllib.parse import urlparse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY


class Tls(Module):
    name = "recon.tls"
    stage = "recon"
    description = "Report TLS certificate subject, issuer, and validity"

    def run(self, ctx) -> list[Finding]:
        host = urlparse(ctx.target).hostname or ctx.target
        port = urlparse(ctx.target).port or 443
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert() or {}
                    findings = [
                        Finding(
                            self.name,
                            ctx.target,
                            Severity.INFO,
                            f"tls protocol: {tls.version()}",
                            f"host={host} port={port}",
                            {"protocol": tls.version()},
                        )
                    ]
        except (ssl.SSLError, OSError) as exc:
            return [Finding(self.name, ctx.target, Severity.INFO, "tls handshake failed", str(exc))]
        for field in ("subject", "issuer", "notAfter", "subjectAltName"):
            if cert.get(field):
                findings.append(
                    Finding(self.name, ctx.target, Severity.INFO, f"cert {field}", str(cert[field]), {"field": field})
                )
        return findings


REGISTRY.register(Tls())
