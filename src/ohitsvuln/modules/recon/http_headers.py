from __future__ import annotations

import urllib.request

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


class HttpHeaders(Module):
    name = "recon.http_headers"
    stage = "recon"
    description = "Fetch response headers and flag missing security headers"

    def run(self, ctx) -> list[Finding]:
        host = ctx.authorize()
        request = urllib.request.Request(ctx.target, method="HEAD")
        with urllib.request.urlopen(request, timeout=10) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
        missing = [h for h in SECURITY_HEADERS if h not in headers]
        findings = [
            Finding(
                module=self.name,
                target=ctx.target,
                severity=Severity.INFO,
                title=f"missing security header: {header}",
                evidence=f"host={host}",
                data={"header": header},
            )
            for header in missing
        ]
        if not findings:
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="security headers present",
                    evidence=f"host={host}",
                )
            )
        return findings


REGISTRY.register(HttpHeaders())
