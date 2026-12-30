"""recon.robots - fetch robots.txt and report disallowed paths.

Reference: ired.team cheatsheet "HTTP Brute-Force & Vulnerability Scanning".
"""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urljoin

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY


class Robots(Module):
    name = "recon.robots"
    stage = "recon"
    description = "Fetch /robots.txt and list disallowed paths"

    def run(self, ctx) -> list[Finding]:
        ctx.authorize()
        url = urljoin(ctx.target if ctx.target.endswith("/") else ctx.target + "/", "robots.txt")
        try:
            with urllib.request.urlopen(url, timeout=10) as response:
                body = response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            return [
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="robots.txt not available",
                    evidence=str(exc),
                )
            ]
        paths = [line.split(":", 1)[1].strip() for line in body.splitlines() if line.lower().startswith("disallow:")]
        paths = [p for p in paths if p]
        return [
            Finding(
                module=self.name,
                target=ctx.target,
                severity=Severity.LOW,
                title=f"robots disallow: {path}",
                evidence=url,
                data={"path": path},
            )
            for path in paths
        ] or [
            Finding(module=self.name, target=ctx.target, severity=Severity.INFO, title="robots.txt has no disallow", evidence=url)
        ]


REGISTRY.register(Robots())
