"""Tests for recon phase completion modules. Local servers only."""

from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from ohitsvuln.core.context import RunContext
from ohitsvuln.core.finding import Severity
from ohitsvuln.core.scope import Scope
from ohitsvuln.modules.recon.http_methods import HttpMethods
from ohitsvuln.modules.recon.paths import Paths
from ohitsvuln.modules.recon.subdomains import Subdomains
from ohitsvuln.modules.recon.tech_fingerprint import TechFingerprint
from ohitsvuln.modules.recon.tls import Tls
from ohitsvuln.modules.recon.well_known import WellKnown


def _ctx(target: str, **options) -> RunContext:
    host = target.split("//")[-1].split("/")[0].split(":")[0]
    return RunContext(target, scope=Scope([host]), options=options)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.send_header("Server", "TestServer/1.0")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>__NEXT_DATA__ wp-content</body></html>")
        elif self.path in ("/admin", "/.env"):
            self.send_response(200)
            self.end_headers()
        elif self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Contact: security@example.com")
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.end_headers()

    def do_TRACE(self):  # noqa: N802
        self.send_response(405)
        self.end_headers()

    def log_message(self, *args):
        pass


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_tech_fingerprint_detects_server_and_markers():
    server = _serve(_Handler)
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        findings = TechFingerprint().run(_ctx(target))
    finally:
        server.shutdown()
        server.server_close()
    titles = [f.title for f in findings]
    assert "server: TestServer/1.0" in titles
    assert "technology: next.js" in titles
    assert "technology: wordpress" in titles


def test_http_methods_reports_options_allow():
    server = _serve(_Handler)
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        findings = HttpMethods().run(_ctx(target))
    finally:
        server.shutdown()
        server.server_close()
    options = next(f for f in findings if f.data.get("method") == "OPTIONS")
    assert options.data["allow"] == "GET, POST, OPTIONS"
    trace = next(f for f in findings if f.data.get("method") == "TRACE")
    assert trace.severity is Severity.INFO


def test_paths_finds_admin_and_env():
    server = _serve(_Handler)
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        ctx = _ctx(target, paths="admin,.env,missing")
        findings = Paths().run(ctx)
    finally:
        server.shutdown()
        server.server_close()
    titles = [f.title for f in findings]
    assert "admin -> 200" in titles
    assert ".env -> 200" in titles
    assert not any("missing" in t for t in titles)


def test_well_known_reports_security_txt():
    server = _serve(_Handler)
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        findings = WellKnown().run(_ctx(target))
    finally:
        server.shutdown()
        server.server_close()
    assert any("security.txt" in f.title for f in findings)


def test_tls_handshake_failure_is_reported():
    # Plain HTTP listener has no TLS; module must report cleanly, not raise.
    server = _serve(_Handler)
    try:
        target = f"https://127.0.0.1:{server.server_address[1]}"
        ctx = _ctx(target)
        ctx.options["timeout"] = 1
        findings = Tls().run(ctx)
    finally:
        server.shutdown()
        server.server_close()
    assert findings[0].title == "tls handshake failed"


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_tls_reports_protocol_and_unverified_cert():
    server = _serve(_Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FIXTURES / "cert.pem", FIXTURES / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        target = f"https://127.0.0.1:{server.server_address[1]}"
        findings = Tls().run(_ctx(target))
    finally:
        server.shutdown()
        server.server_close()
    titles = [f.title for f in findings]
    assert any(t.startswith("tls protocol:") for t in titles)
    assert any(t.startswith("tls cipher:") for t in titles)
    assert any(t.startswith("cert sha256:") for t in titles)
    assert "certificate not verified" in titles
    assert any(t.startswith("cert subject") for t in titles)


def test_subdomains_returns_findings_without_network():
    subdomains = Subdomains()
    findings = subdomains.run(_ctx("http://base.invalid", words="www", timeout=1))
    # A subdomain of an unresolvable base must report the empty case instead of raising.
    assert findings[0].title == "no subdomains resolved"
