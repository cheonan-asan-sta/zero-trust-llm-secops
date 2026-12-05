import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.security import Principal, Role
from app.services.web_access_evidence import (
    ACCESS_PATH,
    CAPTURE_STATE,
    WebAccessCapture,
    WebAccessEvidence,
)
from app.zero_trust_models import ProtectedAccessRequest, ProtectedAccessResult
from scripts.f1_lab.web_request_capture import Capture, RequestCaptureMiddleware
from scripts.local_oidc_web_access import LocalWebAccessObserver, access_review


def bound_access():
    principal = Principal("operator", "tenant", frozenset({Role.ANALYST}), "oidc",
                          oidc_session_id="provider-session")
    request = ProtectedAccessRequest(
        session_id="gateway-session", resource_id="department-read", action="READ", grant_token="t"*32,
    )
    policy = "f"*64
    capture = WebAccessCapture("1"*32, "POST", "a"*64, "b"*64)
    issuer = "http://127.0.0.1:8080/realms/local"
    return principal, request, policy, capture, issuer


def test_binding_depends_on_observed_request_and_both_session_scopes():
    principal, request, policy, capture, issuer = bound_access()
    original = capture.correlate(principal, request, policy, issuer)
    assert original is not None
    for field, different in (("request_id", "2"*32), ("target_sha256", "d"*64), ("body_sha256", "e"*64)):
        assert replace(capture, **{field: different}).correlate(principal, request, policy, issuer) != original
    for field, different in (("tenant_id", "other"), ("oidc_session_id", "other"), ("subject", "other")):
        assert capture.correlate(replace(principal, **{field: different}), request, policy, issuer) != original
    for field in ("session_id", "resource_id"):
        other = request.model_copy(update={field: "another"})
        assert capture.correlate(principal, other, policy, issuer) != original
    assert capture.correlate(principal, request, "a"*64, issuer) != original
    assert capture.correlate(principal, request, policy, issuer + "-other") != original
    assert capture.correlate(replace(principal, auth_method="api_key"), request, policy, issuer) is None


@pytest.mark.parametrize("content_alert,result", [(False, False), (True, True), (None, True)])
def test_only_access_confirmation_review_can_be_resolved(content_alert, result):
    principal, request, policy, capture, issuer = bound_access()
    correlation = capture.correlate(principal, request, policy, issuer)
    evidence = WebAccessEvidence.from_result(
        capture, correlation, policy, request,
        ProtectedAccessResult(allowed=True, reason_code="ACCESS_GRANTED", session_version=2),
    )
    event = Capture(
        capture.request_id, capture.method, capture.target_sha256, ACCESS_PATH, capture.body_sha256,
        20, True, "127.0.0.1", 200, datetime.now(UTC), None, "complete",
        access_evidence=evidence, provider_identity_sha256=evidence.identity_sha256,
    )
    assert access_review(event, content_alert) is result
    for change in (
        {"access_evidence": None}, {"body_complete": False}, {"request_id": "2"*32},
        {"body_sha256": "0"*64}, {"status": 403}, {"provider_identity_sha256": "0"*64},
        {"raw_target": ACCESS_PATH + "?view=other"}, {"access_evidence": replace(evidence, allowed=False)},
        {"access_evidence": replace(evidence, session_version=None)},
    ):
        assert access_review(replace(event, **change), False) is True


def test_protected_route_keeps_response_when_optional_receipt_write_fails(monkeypatch):
    monkeypatch.setenv("APP_ENVIRONMENT", "test")
    app = FastAPI()

    @app.post(ACCESS_PATH)
    async def protected(request: Request):
        assert isinstance(getattr(request.state, CAPTURE_STATE), WebAccessCapture)
        return {"allowed": True}

    def unavailable(_capture):
        raise OSError("temporary local receipt I/O failure")

    app.add_middleware(RequestCaptureMiddleware, sink=unavailable, protected_access_only=True)
    with TestClient(app) as client:
        response = client.post(ACCESS_PATH, json={"example": "ordinary"})
    assert response.status_code == 200 and response.json() == {"allowed": True}
    assert "x-capture-id" not in response.headers


def test_protected_capture_records_incomplete_body_and_requires_review(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENVIRONMENT", "test")
    directory = tmp_path / "web-receipts"
    observer = LocalWebAccessObserver(directory)
    sent = []

    async def protected(_scope, _receive, _send):
        pytest.fail("a malformed stream must not reach the protected handler")

    async def receive():
        return {}

    async def send(message):
        sent.append(message)

    capture = RequestCaptureMiddleware(protected, sink=observer, protected_access_only=True)
    asyncio.run(capture({
        "type": "http", "method": "POST", "path": ACCESS_PATH,
        "raw_path": ACCESS_PATH.encode(), "client": ("127.0.0.1", 1), "headers": [],
    }, receive, send))
    receipt_path, = directory.iterdir()
    receipt = json.loads(receipt_path.read_bytes())
    assert sent[0]["status"] == receipt["status"] == 400
    assert dict(sent[0]["headers"])[b"x-capture-id"].decode() == receipt["request_id"]
    assert receipt["capture_state"] == "invalid_body_stream"
    assert receipt["body_complete"] is False and receipt["body_sha256"] is None
    assert receipt["body_bytes"] == 0
    assert receipt["access_review_with_authority"] is True and receipt["access_allowed"] is None
    assert "raw_target" not in receipt


def test_protected_capture_records_analysis_failure_for_review(tmp_path, monkeypatch):
    directory = tmp_path / "web-receipts"
    observer = LocalWebAccessObserver(directory)
    _, _, _, capture, _ = bound_access()
    event = Capture(
        capture.request_id, capture.method, capture.target_sha256, ACCESS_PATH, capture.body_sha256,
        20, True, "127.0.0.1", 200, datetime.now(UTC), None, "complete",
    )

    def unavailable(*_args):
        raise ValueError("private analysis details")

    monkeypatch.setattr("scripts.local_oidc_web_access.forecast", unavailable)
    observer(event)
    receipt_path, = directory.iterdir()
    raw = receipt_path.read_bytes()
    receipt = json.loads(raw)
    assert b"private analysis details" not in raw
    assert receipt["content_analysis_state"] == "unavailable"
    assert receipt["original_web_content_alert"] is None
    assert receipt["access_review_with_authority"] is True
    assert receipt["status"] == 200 and receipt["body_sha256"] == capture.body_sha256
