"""End-to-end probe against a throwaway HTTPS server with a self-signed cert.

Exercises the socket path: an untrusted certificate must be reported, not crash,
and the handshake must still negotiate a modern protocol.
"""

import http.server
import ssl
import threading
from pathlib import Path

import pytest

from tlsaudit.checks import evaluate
from tlsaudit.model import Severity
from tlsaudit.probe import probe

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def https_server():
    class Quiet(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Quiet)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(FIXTURES / "cert.pem", FIXTURES / "key.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        thread.join(timeout=2)


def test_self_signed_server_is_flagged(https_server):
    obs = probe("localhost", https_server, timeout=3.0)
    assert obs.reachable
    assert obs.cert_error is not None          # self-signed -> not trusted
    assert obs.negotiated and obs.negotiated >= "TLSv1.2"

    report = evaluate(obs)
    assert report.grade == "F"
    assert any(f.check == "certificate-trust" and f.severity is Severity.HIGH
               for f in report.findings)


def test_unreachable_port_is_handled():
    obs = probe("127.0.0.1", 9, timeout=1.0)   # discard port, nothing listening
    assert not obs.reachable
    assert obs.error
    assert evaluate(obs).grade == "-"
