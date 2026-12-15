"""Local control link. No model or remote network calls."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import serim_portal_activity as activity
from scripts.serim_mtls import studio_channel


@contextmanager
def journal():
    calls = []

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"records":[],"studio":{"current":null}}')

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as service:
        worker = Thread(target=service.serve_forever)
        worker.start()
        try:
            yield service.server_port, calls
        finally:
            service.shutdown()
            worker.join()


def test_verified_control_link_and_no_downgrade(tmp_path, monkeypatch):
    profile = activity.PortalProfile(
        backend_port=53219, tenant_id="local", bridge="a"*64, studio=True, mtls=True,
    )
    settings = SimpleNamespace(serim_portal_activity_profile=tmp_path / "profile.json")
    monkeypatch.setattr(activity, "get_settings", lambda: settings)
    with journal() as (port, calls):
        with studio_channel(tmp_path, port, profile.bridge) as endpoint:
            profile.backend_port = endpoint
            view = activity.read_journal(profile, "")
            assert view.studio.channel.protocol.startswith("TLSv1.")
            assert view.studio.channel.client != view.studio.channel.server
            assert "PRIVATE KEY" not in view.model_dump_json()
            assert calls == ["/_serim/audit?request_id="]
            (tmp_path / "studio-client.pem").unlink()
            with pytest.raises(HTTPException) as err:
                activity.read_journal(profile, "")
            assert err.value.status_code == 503
            assert len(calls) == 1
        profile.backend_port = port
        with pytest.raises(HTTPException):
            activity.read_journal(profile, "")
        assert len(calls) == 1
        profile.mtls = False
        assert activity.read_journal(profile, "").studio.channel is None
