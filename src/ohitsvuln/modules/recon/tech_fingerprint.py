"""recon.tech_fingerprint - infer server stack from headers and body.

Reference: ired.team cheatsheet "Banner Grabbing" / "HTTP Brute-Force".
"""

from __future__ import annotations

import re
import urllib.error
import urllib.request

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

BODY_MARKERS = {
    "wordpress": re.compile(r"wp-content|wp-includes", re.I),
    "drupal": re.compile(r"Drupal", re.I),
    "joomla": re.compile(r"/media/jui/|joomla", re.I),
    "react": re.compile(r"data-reactroot|__REACT_DEVTOOLS", re.I),
    "next.js": re.compile(r"__NEXT_DATA__", re.I),
    "laravel": re.compile(r"laravel_session|csrf-token", re.I),
}


class TechFingerprint(Module):
    name = "recon.tech_fingerprint"
    stage = "recon"
    description = "Identify server stack from response headers and body markers"

    def run(self, ctx) -> list[Finding]:
        ctx.authorize()
        findings: list[Finding] = []
        try:
            with urllib.request.urlopen(ctx.target, timeout=10) as response:
                headers = {k.lower(): v for k, v in response.headers.items()}
                body = response.read(65536).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            return [Finding(self.name, ctx.target, Severity.INFO, "fingerprint fetch failed", str(exc))]

        if "server" in headers:
            findings.append(
                Finding(self.name, ctx.target, Severity.INFO, f"server: {headers['server']}", headers["server"])
            )
        if "x-powered-by" in headers:
            findings.append(
                Finding(self.name, ctx.target, Severity.INFO, f"powered by: {headers['x-powered-by']}", headers["x-powered-by"])
            )
        for cookie in headers.get("set-cookie", "").split(","):
            name = cookie.split("=", 1)[0].strip()
            if name:
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"cookie: {name}", cookie.strip()))
        for tech, pattern in BODY_MARKERS.items():
            if pattern.search(body):
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"technology: {tech}", pattern.pattern))
        if not findings:
            findings.append(Finding(self.name, ctx.target, Severity.INFO, "no fingerprint markers", ctx.target))
        return findings


REGISTRY.register(TechFingerprint())
