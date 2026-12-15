"""Temporary mutual TLS endpoint for the studio's two local control routes."""
import hashlib
import hmac
import re
import ssl
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from cryptography.hazmat.primitives import serialization

from scripts.mtls_fixtures import authority, leaf


@contextmanager
def studio_channel(directory: Path, upstream_port: int, bridge: str):
    ca = authority("Serim local studio")
    server = leaf(ca, "portal.serim.test", server=True)
    client = leaf(ca, "monitor.serim.test")
    root = ca[1].public_bytes(serialization.Encoding.PEM)
    (directory / "studio-ca.pem").write_bytes(root)
    for name, pair in [("client", client), ("server", server)]:
        path = directory / f"studio-{name}.pem"
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(pair["cert"] + pair["key"], encoding="ascii")

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(cadata=root.decode("ascii"))
    tls.load_cert_chain(directory / "studio-server.pem")
    (directory / "studio-server.pem").unlink()
    expected = client["fingerprint"]
    del ca, client, server

    class Endpoint(ThreadingHTTPServer):
        def finish_request(self, request, client_address):
            request.settimeout(4)
            try:
                with tls.wrap_socket(request, server_side=True) as channel:
                    peer = hashlib.sha256(channel.getpeercert(binary_form=True)).hexdigest()
                    if hmac.compare_digest(peer, expected):
                        super().finish_request(channel, client_address)
            except OSError:
                return

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if not re.fullmatch(r"/_serim/audit\?request_id=(?:[a-f0-9]{32})?", self.path):
                return self.send_error(404)
            self.relay(None, {})

        def do_POST(self):
            ref = self.headers.get("X-Request-ID", "")
            size = self.headers.get("Content-Length", "")
            if (self.path != "/_serim/studio" or not re.fullmatch("[a-f0-9]{32}", ref)
                    or not re.fullmatch("[0-9]{1,5}", size) or not 0 < int(size) <= 8192
                    or self.headers.get_content_type() != "application/json"):
                return self.send_error(400)
            body = self.rfile.read(int(size))
            if len(body) != int(size):
                return self.send_error(400)
            self.relay(body, {"Content-Type": "application/json", "X-Request-ID": ref})

        def relay(self, body, headers):
            if not hmac.compare_digest(self.headers.get("X-Fixture-Bridge", "").encode(), bridge.encode()):
                return self.send_error(403)
            headers["X-Fixture-Bridge"] = bridge
            target = HTTPConnection("127.0.0.1", upstream_port, timeout=2)
            try:
                target.request(self.command, self.path, body=body, headers=headers)
                reply = target.getresponse()
                data = reply.read(32769)
                if len(data) > 32768 or reply.headers.get_content_type() != "application/json":
                    return self.send_error(502)
                self.send_response(reply.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Studio-Peer", expected)
                self.end_headers()
                self.wfile.write(data)
            except (HTTPException, OSError):
                self.close_connection = True
            finally:
                target.close()

    with Endpoint(("127.0.0.1", 0), Relay) as endpoint:
        worker = Thread(target=endpoint.serve_forever, daemon=True)
        worker.start()
        try:
            yield endpoint.server_port
        finally:
            endpoint.shutdown()
            worker.join()
