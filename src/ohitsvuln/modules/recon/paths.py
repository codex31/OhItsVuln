"""recon.paths - probe common admin paths (HTTP brute-force).

Reference: ired.team cheatsheet "HTTP Brute-Force & Vulnerability Scanning".
"""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urljoin

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

DEFAULT_PATHS = ("admin", "admin/", "login", "wp-admin/", ".git/HEAD", ".env", "phpinfo.php", "api/")


class Paths(Module):
    name = "recon.paths"
    stage = "recon"
    description = "Probe common admin/sensitive paths"
    options = {"paths": "comma-separated override for DEFAULT_PATHS"}

    def run(self, ctx) -> list[Finding]:
        ctx.authorize()
        base = ctx.target if ctx.target.endswith("/") else ctx.target + "/"
        raw = ctx.options.get("paths")
        paths = [p.strip() for p in raw.split(",") if p.strip()] if raw else list(DEFAULT_PATHS)
        findings: list[Finding] = []
        for path in paths:
            url = urljoin(base, path)
            request = urllib.request.Request(url, method="GET")
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    status = response.status
            except urllib.error.HTTPError as exc:
                status = exc.code
            except (urllib.error.URLError, OSError) as exc:
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"{path} probe failed", str(exc)))
                continue
            if status in (200, 204, 301, 302, 403):
                severity = Severity.LOW if status == 200 else Severity.INFO
                findings.append(
                    Finding(self.name, ctx.target, severity, f"{path} -> {status}", url, {"path": path, "status": status})
                )
        if not findings:
            findings.append(Finding(self.name, ctx.target, Severity.INFO, "no interesting paths", base))
        return findings


REGISTRY.register(Paths())
