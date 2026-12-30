"""recon.http_methods - probe allowed HTTP methods.

Reference: ired.team cheatsheet "Banner Grabbing" (curl -vX target).
"""

from __future__ import annotations

import urllib.error
import urllib.request

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

PROBE_METHODS = ("OPTIONS", "TRACE")


class HttpMethods(Module):
    name = "recon.http_methods"
    stage = "recon"
    description = "Probe OPTIONS/TRACE and report allowed methods"

    def run(self, ctx) -> list[Finding]:
        ctx.authorize()
        findings: list[Finding] = []
        for method in PROBE_METHODS:
            request = urllib.request.Request(ctx.target, method=method)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    status = response.status
                    allow = response.headers.get("Allow", "")
            except urllib.error.HTTPError as exc:
                status = exc.code
                allow = exc.headers.get("Allow", "")
            except (urllib.error.URLError, OSError) as exc:
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"{method} probe failed", str(exc)))
                continue
            evidence = f"status={status}"
            if allow:
                evidence += f" allow={allow}"
            severity = Severity.LOW if method == "TRACE" and status < 400 else Severity.INFO
            findings.append(
                Finding(self.name, ctx.target, severity, f"{method} -> {status}", evidence, {"method": method, "status": status, "allow": allow})
            )
        return findings


REGISTRY.register(HttpMethods())
