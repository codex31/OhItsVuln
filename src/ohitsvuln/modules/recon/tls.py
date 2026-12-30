"""recon.tls - inspect TLS certificate and protocol on HTTPS targets.

Reference: ired.team cheatsheet "Banner Grabbing".
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import tempfile
from urllib.parse import urlparse

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY


def _decode_der(der: bytes) -> dict:
    """Decode a DER cert with stdlib by handing ssl a temporary PEM file."""
    if not der:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        return ssl._ssl._test_decode_cert(path)
    except (OSError, ssl.SSLError, AttributeError):
        return {}
    finally:
        if path:
            import os

            os.unlink(path)


def _handshake(host: str, port: int, verify: bool):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            binary = tls.getpeercert(binary_form=True)
            return {
                "protocol": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else "",
                "cert": tls.getpeercert() if verify else _decode_der(binary),
                "fingerprint": hashlib.sha256(binary).hexdigest() if binary else "",
            }


class Tls(Module):
    name = "recon.tls"
    stage = "recon"
    description = "Report TLS protocol, cipher, certificate details or unverified fingerprint"

    def run(self, ctx) -> list[Finding]:
        host = urlparse(ctx.target).hostname or ctx.target
        port = urlparse(ctx.target).port or 443
        verified = True
        try:
            info = _handshake(host, port, verify=True)
        except ssl.SSLCertVerificationError:
            verified = False
            try:
                info = _handshake(host, port, verify=False)
            except (ssl.SSLError, OSError) as exc:
                return [Finding(self.name, ctx.target, Severity.INFO, "tls handshake failed", str(exc))]
        except (ssl.SSLError, OSError) as exc:
            return [Finding(self.name, ctx.target, Severity.INFO, "tls handshake failed", str(exc))]

        evidence = f"host={host} port={port}"
        findings = [
            Finding(
                self.name,
                ctx.target,
                Severity.INFO,
                f"tls protocol: {info['protocol']}",
                evidence,
                {"protocol": info["protocol"]},
            )
        ]
        if info["cipher"]:
            findings.append(
                Finding(self.name, ctx.target, Severity.INFO, f"tls cipher: {info['cipher']}", evidence, {"cipher": info["cipher"]})
            )
        if info["fingerprint"]:
            findings.append(
                Finding(
                    self.name,
                    ctx.target,
                    Severity.INFO,
                    f"cert sha256: {info['fingerprint']}",
                    evidence,
                    {"fingerprint": info["fingerprint"]},
                )
            )
        if not verified:
            findings.append(
                Finding(
                    self.name,
                    ctx.target,
                    Severity.LOW,
                    "certificate not verified",
                    f"{evidence} reason=untrusted-or-hostname-mismatch",
                )
            )
        cert = info["cert"]
        for field in ("subject", "issuer", "notAfter", "subjectAltName"):
            if cert.get(field):
                findings.append(
                    Finding(self.name, ctx.target, Severity.INFO, f"cert {field}", str(cert[field]), {"field": field})
                )
        return findings


REGISTRY.register(Tls())