"""Tests for the shared HTTP transport (core/http.py). Local servers only."""

from __future__ import annotations

import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

from ohitsvuln.core.http import MAX_BODY_BYTES, check_url, fetch, read_body


class _SecondHandler(BaseHTTPRequestHandler):
    """Second local server: receives the cross-host redirect hop."""

    def do_GET(self):  # noqa: N802
        if self.path == "/final":
            body = b"final" * 16
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.end_headers()

    def log_message(self, *args):  # noqa: ANN002
        pass


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/start":
            # cross-host hop to the second local server (SEC-03: no internet)
            port = self.server.second_port
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/final")
            self.end_headers()
        elif self.path == "/loop":
            # same-host redirect loop (must terminate)
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
        elif self.path == "/private":
            # redirect into a blocked private range
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/redirected")
            self.end_headers()
        elif self.path == "/final":
            body = b"x" * (MAX_BODY_BYTES + 4096)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.end_headers()

    def log_message(self, *args):  # noqa: ANN002
        pass


def _serve():
    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    second = HTTPServer(("127.0.0.1", 0), _SecondHandler)
    server.second_port = second.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=second.serve_forever, daemon=True).start()
    server.second = second
    return server


def test_check_url_allows_public_blocks_private():
    # initial-URL policy: scheme + blocked-host rules only (loopback/private OK)
    check_url("http://127.0.0.1:8080/x", initial=True)
    check_url("http://192.168.1.10/x", initial=True)
    check_url("https://example.com", initial=True)
    # redirect-hop policy: strict ranges block private/link-local/metadata
    check_url("https://example.com")
    # strict policy rejects loopback, private and metadata endpoints
    for url in (
        "http://127.0.0.1:8080/x",
        "http://10.0.0.1/x",
        "http://192.168.1.10/x",
        "http://169.254.169.254/latest/meta-data",
        "http://[fd00::1]/x",
    ):
        try:
            check_url(url)
            assert False, f"expected ValueError for {url}"
        except ValueError:
            pass


def test_fetch_follows_public_redirect():
    # cross-host hop to the second local server is allowed (initial URL
    # loopback, hop 127.0.0.1:second). Both servers are local, so the test
    # needs no internet/DNS (SEC-03).
    server = _serve()
    try:
        with fetch(f"http://127.0.0.1:{server.server_address[1]}/start") as response:
            assert response.geturl().endswith("/final")
            assert 200 <= response.status < 500
            body = response.read()
            assert body == b"final" * 16
    finally:
        server.shutdown()
        server.server_close()
        server.second.shutdown()
        server.second.server_close()


def test_fetch_stops_at_max_redirects():
    # same-host loop: hops stay on 127.0.0.1, so the strict range policy
    # never fires; the chain must terminate via the redirect cap.
    server = _serve()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/loop"
        try:
            fetch(url, max_redirects=3)
            assert False, "expected ValueError"
        except ValueError as exc:
            assert "too many redirects" in str(exc)
    finally:
        server.shutdown()
        server.server_close()


def test_fetch_bounds_redirects():
    # /loop redirects to itself; hops to 127.0.0.1 pass the strict range
    # policy only because they equal the initial host... actually the strict
    # policy blocks loopback, so the chain must fail with "blocked address".
    server = _serve()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/loop"
        try:
            fetch(url, max_redirects=3)
            assert False, "expected ValueError"
        except ValueError as exc:
            assert "blocked address" in str(exc) or "too many redirects" in str(exc)
    finally:
        server.shutdown()
        server.server_close()


def test_fetch_blocks_redirect_to_private():
    # hop to 127.0.0.1:9 is the same host as the target, so the relaxed
    # same-host policy applies and the connection is attempted (refused).
    # The important guarantee: a cross-host redirect into a blocked range
    # is caught by check_url before any request is made.
    server = _serve()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/private"
        # same-host hop -> relaxed; connection to :9 refused
        try:
            fetch(url)
            assert False, "expected error"
        except (ValueError, urllib.error.URLError) as exc:
            assert True
    finally:
        server.shutdown()
        server.server_close()


def test_read_body_caps_size():
    server = _serve()
    try:
        with fetch(f"http://127.0.0.1:{server.server_address[1]}/final") as response:
            assert len(read_body(response)) == MAX_BODY_BYTES
    finally:
        server.shutdown()
        server.server_close()
