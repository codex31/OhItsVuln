from __future__ import annotations

import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from ohitsvuln import __version__
from ohitsvuln.core.context import RunContext
from ohitsvuln.core.finding import Severity
from ohitsvuln.modules.recon.http_headers import HttpHeaders

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


class _Handler(BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args) -> None:
        pass


def test_version_semver_and_changelog_synced():
    version = (ROOT / "VERSION").read_text().strip()
    assert SEMVER.match(version), version
    assert f"[{version}]" in (ROOT / "CHANGELOG.md").read_text()
    assert __version__ == version


def test_http_headers_flags_missing():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_address[1]}"
        ctx = RunContext(target)
        findings = HttpHeaders().run(ctx)
    finally:
        server.shutdown()
        server.server_close()
    assert findings
    assert any(f.title.startswith("missing security header:") for f in findings)
    # plain HTTP target: HSTS missing is INFO, CSP/XFO carry context-aware risk
    severities = {f.title.split(":")[1].strip(): f.severity for f in findings if f.title.startswith("missing security header:")}
    assert severities["content-security-policy"] is Severity.MEDIUM
    assert severities["x-frame-options"] is Severity.MEDIUM
    assert severities["strict-transport-security"] is Severity.INFO  # plain HTTP
    assert any(f.data.get("https") is False for f in findings)
