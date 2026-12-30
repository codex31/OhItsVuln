"""recon.well_known - fetch security.txt and sitemap.xml.

Reference: ired.team cheatsheet "HTTP Brute-Force & Vulnerability Scanning".
"""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urljoin

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

CANDIDATES = ("/.well-known/security.txt", "/security.txt", "/sitemap.xml")


class WellKnown(Module):
    name = "recon.well_known"
    stage = "recon"
    description = "Fetch security.txt and sitemap.xml for exposed metadata"

    def run(self, ctx) -> list[Finding]:
        ctx.authorize()
        base = ctx.target if ctx.target.endswith("/") else ctx.target + "/"
        findings: list[Finding] = []
        for path in CANDIDATES:
            url = urljoin(base, path.lstrip("/"))
            try:
                with urllib.request.urlopen(url, timeout=10) as response:
                    body = response.read(4096).decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    continue
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"{path} -> {exc.code}", url))
                continue
            except (urllib.error.URLError, OSError) as exc:
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"{path} failed", str(exc)))
                continue
            findings.append(
                Finding(self.name, ctx.target, Severity.LOW if "security" in path else Severity.INFO, f"found: {path}", body.strip()[:500], {"path": path})
            )
        if not findings:
            findings.append(Finding(self.name, ctx.target, Severity.INFO, "no well-known files found", base))
        return findings


REGISTRY.register(WellKnown())
