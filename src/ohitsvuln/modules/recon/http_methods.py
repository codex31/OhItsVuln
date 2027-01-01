"""recon.http_methods - probe allowed HTTP methods.
Reference: ired.team cheatsheet "Banner Grabbing" (curl -vX target).

Distinguishes three things per method:
- supported: the server answered the probe (not 405/501);
- allowed: the method is advertised (Allow header, or a 2xx answer);
- risky: TRACE is a real finding only when the response echoes the request
  (cross-site tracing / XST) - a bare 2xx is not proof of risk.
"""
from __future__ import annotations
import urllib.error
import urllib.parse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.http import fetch
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY

PROBE_METHODS = ("OPTIONS", "TRACE")

# Methods whose presence in an Allow header or a 2xx answer signals support.
_SUPPORTED = {"OPTIONS", "TRACE", "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"}

# Methods with a distinct risk profile when supported.
_RISKY_METHODS = {
    "TRACE": "cross-site tracing (XST): TRACE echoes the request body, which can leak cookies to an attacker page",
    "PUT": "arbitrary file write/upload surface if not restricted",
    "DELETE": "resource deletion surface if not restricted",
    "PATCH": "partial-update surface if not restricted",
}


class HttpMethods(Module):
    name = "recon.http_methods"
    stage = "recon"
    description = "Probe OPTIONS/TRACE and report allowed methods with risk context"

    def run(self, ctx) -> list[Finding]:
        findings: list[Finding] = []
        for method in PROBE_METHODS:
            try:
                with fetch(ctx.target, method=method) as response:
                    status = response.status
                    allow = response.headers.get("Allow", "")
                    body = response.read(4096)
            except urllib.error.HTTPError as exc:
                status = exc.code
                allow = exc.headers.get("Allow", "")
                body = exc.read(4096) if hasattr(exc, "read") else b""
            except (urllib.error.URLError, OSError, ValueError) as exc:
                findings.append(Finding(self.name, ctx.target, Severity.INFO, f"{method} probe failed", str(exc)))
                continue
            supported = status not in (405, 501)
            allowed = allow and method.upper() in {m.strip().upper() for m in allow.split(",")}
            if not allowed and status >= 400:
                allowed = False
            elif not allowed and status < 400:
                allowed = True
            evidence = f"status={status}"
            if allow:
                evidence += f" allow={allow}"
            data = {
                "method": method,
                "status": status,
                "allow": allow,
                "supported": supported,
                "allowed": allowed,
            }
            severity = Severity.INFO
            if method == "TRACE" and supported and status < 400:
                # A 2xx TRACE answer is only risky when it echoes the request.
                # Pass the headers this probe really sent so the comparison
                # is against the actual request, not a guess (SEC-04).
                sent = {
                    "User-Agent": "OhItsVuln",
                    "Accept": "*/*",
                    "Host": urllib.parse.urlparse(ctx.target).hostname or "",
                }
                if self._trace_echoes(body, sent):
                    data["risk"] = "xst"
                    severity = Severity.LOW
                    evidence += " (echoed request: XST risk)"
                else:
                    data["risk"] = "supported"
                    evidence += " (supported, no echo observed)"
            elif method in _RISKY_METHODS and allowed:
                data["risk"] = "allowed"
                severity = Severity.LOW
                evidence += f" ({_RISKY_METHODS[method]})"
            findings.append(
                Finding(self.name, ctx.target, severity, f"{method} -> {status}", evidence, data)
            )
        return findings

    @staticmethod
    def _trace_echoes(body: bytes, sent_headers: dict[str, str] | None = None) -> bool:
        """True when the TRACE response reflects the actual request.

        A reflection counts when the body contains the request line
        (method + path) or the exact header name/value pairs this probe
        really sent (SEC-04): a generic 200 with a body is not proof of
        echo, and bare header names (e.g. "host:") can appear by chance.
        """
        lowered = body.lower()
        request_line = b"trace / http/1.1"
        # request-line method+path, e.g. "TRACE /" or "trace /"
        if b"trace /" in lowered:
            return True
        sent_headers = sent_headers or {"User-Agent": "OhItsVuln", "Accept": "*/*"}
        for name, value in sent_headers.items():
            pair = f"{name.lower()}: {value.lower()}".encode()
            if pair in lowered:
                return True
        return False


REGISTRY.register(HttpMethods())
