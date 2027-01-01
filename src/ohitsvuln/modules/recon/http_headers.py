from __future__ import annotations
import urllib.error

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.http import fetch
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

# Header -> (risk, rationale). Risk reflects impact when the header is
# missing on an HTTPS site; the same header is informational on plain HTTP
# (see _severity for the HTTPS-context adjustment).
_HEADER_RISK = {
    "strict-transport-security": (Severity.LOW, "downgrade/MITM risk without HSTS on HTTPS"),
    "content-security-policy": (Severity.MEDIUM, "XSS and injection surface without CSP"),
    "x-frame-options": (Severity.MEDIUM, "clickjacking without frame ancestors"),
    "x-content-type-options": (Severity.LOW, "MIME sniffing without nosniff"),
    "referrer-policy": (Severity.LOW, "referrer leakage without referrer-policy"),
}

# Headers that matter most on HTTPS sites; missing on plain HTTP is still
# reported but downgraded to INFO because the threat model differs.
_HTTPS_ONLY_HEADERS = ("strict-transport-security",)


class HttpHeaders(Module):
    name = "recon.http_headers"
    stage = "recon"
    description = "Fetch response headers and flag missing security headers"

    def run(self, ctx) -> list[Finding]:
        host = ctx.host
        https = ctx.target.lower().startswith("https://")
        headers = self._fetch_headers(ctx.target)
        if headers is None:
            return [
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=Severity.INFO,
                    title="header fetch failed (HEAD and GET)",
                    evidence=f"host={host}",
                )
            ]
        findings: list[Finding] = []
        for header in _HEADER_RISK:
            if header in headers:
                continue
            risk, rationale = _HEADER_RISK[header]
            findings.append(
                Finding(
                    module=self.name,
                    target=ctx.target,
                    severity=self._severity(risk, https, header),
                    title=f"missing security header: {header}",
                    evidence=f"host={host} - {rationale}",
                    data={"header": header, "https": https},
                )
            )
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

    @staticmethod
    def _severity(risk: Severity, https: bool, header: str) -> Severity:
        """HTTPS-only headers missing on plain HTTP are informational."""
        if not https and header in _HTTPS_ONLY_HEADERS:
            return Severity.INFO
        return risk

    @staticmethod
    def _fetch_headers(target: str) -> dict | None:
        """HEAD first; fall back to GET when HEAD is not supported."""
        try:
            with fetch(target, method="HEAD") as response:
                return {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as exc:
            if exc.code not in (405, 501):
                return None
        except (urllib.error.URLError, OSError, ValueError):
            return None
        try:
            with fetch(target, method="GET") as response:
                return {k.lower(): v for k, v in response.headers.items()}
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError):
            return None


REGISTRY.register(HttpHeaders())
