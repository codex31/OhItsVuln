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
                if self._trace_echoes(body):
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
    def _trace_echoes(body: bytes, request_line: str = "TRACE / HTTP/1.1") -> bool:
        """True when the TRACE response reflects the actual request.

        Compare the response body against the request line and the headers
        this probe really sends (SEC-04): a generic 200 with a body is not
        proof of echo. A reflection counts when the body contains the
        request-line method+path or a header name/value we sent.
        """
        lowered = body.lower()
        request_lower = request_line.lower().encode()
        # request line: e.g. "trace / HTTP/1.1"
        if request_lower.split(b" ", 1)[0] + b" /" in lowered or request_lower in lowered:
            return True
        # sent headers reflected back
        sent = (
            b"user-agent:",
            b"host:",
            b"connection:",
            b"accept:",
            b"x-http-method-override",
        )
        return any(marker in lowered for marker in sent)


REGISTRY.register(HttpMethods())
