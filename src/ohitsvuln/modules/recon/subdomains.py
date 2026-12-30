"""recon.subdomains - test subdomain labels against a wordlist.

Reference: ired.team cheatsheet "DNS lookups, Zone Transfers & Brute-Force".
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

DEFAULT_WORDS = ("www", "mail", "api", "dev", "staging", "admin", "vpn", "sso", "git", "test")


class Subdomains(Module):
    name = "recon.subdomains"
    stage = "recon"
    description = "Resolve common subdomain labels for the target host"
    options = {"words": "comma-separated override for DEFAULT_WORDS", "timeout": "seconds, default 2"}

    def run(self, ctx) -> list[Finding]:
        host = urlparse(ctx.target).hostname or ctx.target
        raw = ctx.options.get("words")
        words = [w.strip() for w in raw.split(",") if w.strip()] if raw else list(DEFAULT_WORDS)
        timeout = float(ctx.options.get("timeout", 2))
        findings: list[Finding] = []
        for word in words:
            candidate = f"{word}.{host}"
            previous = socket.getdefaulttimeout()
            socket.setdefaulttimeout(timeout)
            try:
                info = socket.getaddrinfo(candidate, None)
            except socket.gaierror:
                continue
            finally:
                socket.setdefaulttimeout(previous)
            address = sorted({entry[4][0] for entry in info})[0]
            findings.append(
                Finding(
                    self.name,
                    ctx.target,
                    Severity.INFO,
                    f"subdomain: {candidate}",
                    f"{candidate} -> {address}",
                    {"subdomain": candidate, "address": address},
                )
            )
        if not findings:
            findings.append(Finding(self.name, ctx.target, Severity.INFO, "no subdomains resolved", host))
        return findings


REGISTRY.register(Subdomains())
