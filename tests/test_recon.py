"""Tests for recon phase modules. Local servers only; no real network."""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from ohitsvuln.core.context import RunContext
from ohitsvuln.core.scope import Scope
from ohitsvuln.modules.recon.dns import Dns
from ohitsvuln.modules.recon.robots import Robots
from ohitsvuln.modules.recon.tcp_ports import TcpPorts


def _ctx(target: str) -> RunContext:
    host = target.split("//")[-1].split("/")[0].split(":")[0]
    return RunContext(target, scope=Scope([host]))


def test_dns_resolves_localhost():
    findings = Dns().run(_ctx("http://localhost"))
    assert any(f.title.startswith("resolved:") for f in findings)


def test_dns_reports_failure_for_unresolvable():
    findings = Dns().run(_ctx("http://nonexistent.invalid"))
    assert findings[0].title == "dns resolution failed"


def test_tcp_ports_detects_open_listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    try:
        ctx = _ctx(f"http://127.0.0.1:{port}")
        ctx.options["ports"] = str(port)
        findings = TcpPorts().run(ctx)
    finally:
        sock.close()
    assert [f.title for f in findings] == [f"open port: {port}"]


def test_tcp_ports_reports_none_open():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    ctx = _ctx(f"http://127.0.0.1:{port}")
    ctx.options["ports"] = str(port)
    findings = TcpPorts().run(ctx)
    assert findings[0].title == "no open common ports"


class _RobotsHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200 if self.path == "/robots.txt" else 404)
        self.end_headers()
        if self.path == "/robots.txt":
            self.wfile.write(b"User-agent: *\nDisallow: /admin\nDisallow: /private\n")

    def log_message(self, *args):
        pass


def test_robots_lists_disallowed_paths():
    server = HTTPServer(("127.0.0.1", 0), _RobotsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        findings = Robots().run(_ctx(target))
    finally:
        server.shutdown()
        server.server_close()
    assert [f.title for f in findings] == ["robots disallow: /admin", "robots disallow: /private"]
