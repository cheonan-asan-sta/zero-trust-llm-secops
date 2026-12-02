import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from app import oidc_logout_api, security
from app.config import Settings
from app.services.oidc_logout_store import provision
from app.services.settled_io import settled_io
from scripts.local_oidc_authority import LocalOIDCAuthority

CLIENT_ID = "fixture-keycloak-browser"
PATH = "/auth/oidc/backchannel-logout"


@dataclass
class Lab:
    authority: LocalOIDCAuthority
    settings: Settings
    client: TestClient
    path: Path
    read_started: Event
    read_released: Event

    def headers(self, sid="signed-session-a", **claims):
        token = self.authority.issue(**({"sid": sid, "azp": CLIENT_ID} | claims))
        return {"Authorization": "Bearer " + token}

    def notification(self, **claims):
        return self.authority.issue(**({
            "aud": CLIENT_ID, "sid": "signed-session-a", "jti": "signed-notice-1",
            "events": {oidc_logout_api.LOGOUT_EVENT: {}},
        } | claims))


@pytest.fixture
def lab(tmp_path, monkeypatch):
    with LocalOIDCAuthority() as authority:
        path = tmp_path / "logout.sqlite3"
        provision(path)
        settings = Settings(
            _env_file=None, app_environment="test", auth_mode="oidc",
            oidc_issuer=authority.issuer, oidc_audience=authority.audience, oidc_jwks_url=authority.jwks_url,
            oidc_logout_db_path=path, oidc_logout_client_id=CLIENT_ID,
        )
        monkeypatch.setattr(security, "get_settings", lambda: settings)
        monkeypatch.setattr(oidc_logout_api, "get_settings", lambda: settings)
        app = FastAPI()
        app.include_router(oidc_logout_api.router)
        started, released = Event(), Event()
        Identity = Annotated[security.Principal, Depends(security.get_principal)]

        @app.get("/protected")
        def protected(principal: Identity):
            return {"tenant": principal.tenant_id}

        @app.get("/read-in-progress")
        async def read_in_progress(request: Request, _: Identity):
            started.set()
            assert await settled_io(released.wait, 5)
            await settled_io(request.state.authentication_revalidator)
            return {"outcome": "released"}

        with TestClient(app) as client:
            yield Lab(authority, settings, client, path, started, released)
    security._jwks_client.cache_clear()


def test_signed_notification_revokes_only_the_matching_session(lab):
    ended = lab.headers()
    independent = lab.headers("signed-session-b")
    other_tenant = lab.headers("signed-session-c", tenant_id="other-tenant")
    for headers in (ended, independent, other_tenant):
        assert lab.client.get("/protected", headers=headers).status_code == 200

    token = lab.notification()
    assert lab.client.post(PATH, data={"logout_token": token, "unknown": "ignored"}).status_code == 200
    assert lab.client.post(PATH, data={"logout_token": token}).status_code == 200
    rejected = lab.client.get("/protected", headers=ended)
    assert rejected.status_code == 401
    assert rejected.json()["detail"] == "Caller session is logged out"
    assert lab.client.get("/protected", headers=lab.headers()).status_code == 401
    for headers in (independent, other_tenant):
        assert lab.client.get("/protected", headers=headers).status_code == 200
    with sqlite3.connect(lab.path) as connection:
        assert connection.execute("SELECT count(*) FROM logout_event").fetchone() == (1,)


def test_notification_applies_before_an_admitted_read_is_returned(lab):
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(lab.client.get, "/read-in-progress", headers=lab.headers())
        try:
            assert lab.read_started.wait(5)
            assert lab.client.post(PATH, data={"logout_token": lab.notification()}).status_code == 200
        finally:
            lab.read_released.set()
        assert pending.result(timeout=5).status_code == 401


@pytest.mark.parametrize("overrides", [
    {"aud": "fixture-other-client"},
    {"iss": "https://other-issuer.example.invalid"},
    {"nonce": "identity-token-context"},
    {"events": {}},
    {"sid": None},
    {"jti": None},
])
def test_notification_must_match_the_registered_logout_contract(lab, overrides):
    response = lab.client.post(PATH, data={"logout_token": lab.notification(**overrides)})
    assert response.status_code == 400
    assert lab.client.get("/protected", headers=lab.headers()).status_code == 200


def test_expired_notification_is_rejected(lab):
    now = datetime.now(UTC)
    expired = lab.notification(iat=now - timedelta(minutes=3), exp=now - timedelta(seconds=1))
    assert lab.client.post(PATH, data={"logout_token": expired}).status_code == 400
    assert lab.client.get("/protected", headers=lab.headers()).status_code == 200


def test_logout_and_access_have_distinct_inputs(lab):
    normal_access = lab.headers()
    assert lab.client.post(PATH, data={"logout_token": normal_access["Authorization"][7:]}).status_code == 400
    assert lab.client.post(PATH, json={"logout_token": lab.notification()}).status_code == 415
    assert lab.client.post(
        PATH, content="logout_token=first&logout_token=second",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    ).status_code == 400
    for headers in (
        lab.headers(None),
        lab.headers(azp="another-client"),
        lab.headers(exp=datetime.now(UTC) + timedelta(minutes=30)),
    ):
        assert lab.client.get("/protected", headers=headers).status_code == 401
    assert lab.client.get("/protected", headers=normal_access).status_code == 200


def test_repeated_event_cannot_change_the_stored_session(lab):
    assert lab.client.post(PATH, data={"logout_token": lab.notification()}).status_code == 200
    conflicting = lab.notification(sid="signed-session-b")
    assert lab.client.post(PATH, data={"logout_token": conflicting}).status_code == 400
    assert lab.client.get("/protected", headers=lab.headers("signed-session-b")).status_code == 200


def test_missing_database_blocks_oidc_and_is_never_recreated_by_requests(lab):
    lab.path.unlink()
    assert lab.client.get("/protected", headers=lab.headers()).status_code == 503
    assert lab.client.post(PATH, data={"logout_token": lab.notification()}).status_code == 503
    assert not lab.path.exists()


def test_existing_oidc_configuration_can_leave_the_receiver_disabled(lab):
    lab.settings.oidc_logout_db_path = None
    lab.settings.oidc_logout_client_id = None
    assert lab.client.post(PATH, data={"logout_token": lab.notification()}).status_code == 404
    assert lab.client.get("/protected", headers=lab.headers(None)).status_code == 200
