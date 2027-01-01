"""recon.robots - fetch robots.txt and report disallowed paths.

Reference: ired.team cheatsheet "HTTP Brute-Force & Vulnerability Scanning".
"""

from __future__ import annotations

import urllib.error
from urllib.parse import urljoin

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.http import fetch, read_body
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY


class Robots(Module):
    name = "recon.robots"
    stage = "recon"
    description = "Fetch /robots.txt and list disallowed paths"

    def run(self, ctx) -> list[Finding]:
        url = urljoin(ctx.target if ctx.target.endswith("/") else ctx.target + "/", "robots.txt")
        try:
            with fetch(url) as response:
                body = read_body(response).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError, ValueError) as exc:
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
