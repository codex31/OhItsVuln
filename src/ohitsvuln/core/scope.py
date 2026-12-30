from __future__ import annotations

from urllib.parse import urlparse


class ScopeViolation(RuntimeError):
    pass


class Scope:
    """Allow-list of hosts a run may touch. Empty list denies everything."""

    def __init__(self, hosts: list[str] | None = None) -> None:
        self.hosts = {h.lower() for h in (hosts or []) if h}

    def authorize(self, target: str) -> str:
        host = urlparse(target).hostname or target
        host = host.lower()
        if host not in self.hosts:
            raise ScopeViolation(f"host not in scope: {host}")
        return host
