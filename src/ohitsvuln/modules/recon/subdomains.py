"""recon.subdomains - test subdomain labels against a wordlist.

Reference: ired.team cheatsheet "DNS lookups, Zone Transfers & Brute-Force".
"""

from __future__ import annotations
import socket
import threading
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
            try:
                # getaddrinfo is not timeout-aware; bound it with a socket
                # timeout applied only around the call, not the process-global
                # setdefaulttimeout, which would affect parallel modules.
                info = _resolve_with_timeout(candidate, timeout)
            except (socket.gaierror, OSError):
                continue
            if not info:
                continue  # timeout or empty resolution: skip, not an error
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


def _resolve_with_timeout(host: str, timeout: float) -> list:
    """getaddrinfo under a per-call timeout without touching global state.

    The blocking resolver call runs in a daemon thread bounded by
    thread.join(timeout); socket.setdefaulttimeout is avoided because it is
    process-global and would affect modules running in parallel workers.
    """

    def _run():
        return socket.getaddrinfo(host, None)

    result: list = []
    error: list = []

    def _worker():
        try:
            result.append(_run())
        except Exception as exc:  # noqa: BLE001 - surfaced to caller below
            error.append(exc)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return []  # resolver still running past timeout
    if error:
        raise error[0]
    return result[0] if result else []


REGISTRY.register(Subdomains())
