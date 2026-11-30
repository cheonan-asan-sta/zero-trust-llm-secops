from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings
from app.services.auth_alert_triage import resolve_auth_alert
from app.zero_trust_api import zero_trust_router
from scripts.local_auth_attempt_lab import LocalAuthAttemptLab
from scripts.local_session_analysis_lab import LocalSessionAnalysisLab


def test_triage_uses_current_verified_session_for_exact_event(tmp_path):
    lab = LocalSessionAnalysisLab(tmp_path / "lab")
    signal, _ = lab.create(
        ("test", False, "remote-read", "employee", "success", True, "READ"),
        evidence_event_id="independent-trace",
    )

    def resolve(event, item):
        return resolve_auth_alert(lab.service, event, item, lab.principal)

    assert resolve(signal.event, signal) == "cleared"
    other = signal.event.model_copy(update={"event_id": "different-trace"})
    assert resolve(other, signal) == "needs_evidence"
    altered = signal.model_copy(update={"signature": "A" * 86})
    assert resolve(signal.event, altered) == "needs_evidence"
    lab.registry["sources"][0]["keys"][0]["enabled"] = False
    lab.save_registry()
    assert resolve(signal.event, signal) == "needs_evidence"


def test_triage_separates_confirmed_policy_block_from_incomplete_observation(tmp_path):
    lab = LocalSessionAnalysisLab(tmp_path / "lab")
    for name, mfa, managed in (
        ("action", "unknown", True),
        ("device", "success", False),
        ("revoked_request", "success", True),
    ):
        signed, _ = lab.create((name, True, "remote-read", "employee", mfa, managed, "READ"))
        assert resolve_auth_alert(lab.service, signed.event, signed, lab.principal) == "confirmed"


def test_triage_keeps_generic_step_up_for_review(tmp_path):
    lab = LocalSessionAnalysisLab(tmp_path / "lab")
    signed, _ = lab.create(
        ("signed", False, "remote-team", "employee", "success", True, "REMOTE_ACCESS")
    )
    assert resolve_auth_alert(lab.service, signed.event, signed, lab.principal) == "needs_evidence"


@pytest.mark.parametrize("bind_challenge", [False, True])
def test_triage_uses_bound_required_mfa_result(tmp_path, bind_challenge):
    lab = LocalSessionAnalysisLab(tmp_path / "lab")
    initial, _ = lab.create(
        ("required_mfa_unknown", True, "remote-read", "employee", "unknown", True, "READ")
    )
    challenge = lab.service.history(initial.session_id, lab.principal)[-1]
    assert challenge.challenge_id
    event = initial.event.model_copy(update={
        "event_id": "required-mfa-follow-up",
        "timestamp": max(datetime.now(UTC), initial.event.timestamp + timedelta(microseconds=1)),
        "auth_context": initial.event.auth_context.model_copy(update={"mfa": "success"}),
    })
    signed = lab.sign(
        event, initial.session_id, expected_version=challenge.version,
        challenge_id=challenge.challenge_id if bind_challenge else None,
    )
    lab.service.evaluate_signed(signed, lab.principal)
    assert resolve_auth_alert(lab.service, event, signed, lab.principal) == (
        "cleared" if bind_challenge else "confirmed"
    )


def test_triage_confirms_server_rejection_of_unregistered_resource(tmp_path):
    lab = LocalSessionAnalysisLab(tmp_path / "lab")
    signed, _ = lab.create(
        ("unregistered_resource", True, "unregistered", "employee", "success", True, "READ")
    )
    assert resolve_auth_alert(lab.service, signed.event, signed, lab.principal) == "confirmed"


def test_auth_alert_triage_api_is_read_only_and_uses_current_evidence(tmp_path, monkeypatch):
    lab = LocalSessionAnalysisLab(tmp_path / "api")
    attempts = LocalAuthAttemptLab(lab)
    key = "local-alert-triage-fixture"
    settings = Settings(
        _env_file=None, app_environment="test", auth_mode="api_key",
        api_key_sha256=sha256(key.encode()).hexdigest(), api_key_subject=lab.principal.subject,
        api_key_tenant_id=lab.principal.tenant_id, api_key_roles="analyst",
    )
    monkeypatch.setattr("app.security.get_settings", lambda: settings)
    app = FastAPI()
    app.include_router(zero_trust_router(lab.service))
    path = "/zero-trust/auth-alerts/triage"
    headers = {"X-API-Key": key}
    with TestClient(app) as client:
        approved, _ = lab.create(("permitted", False, "remote-read", "employee", "success", True, "READ"))
        restricted, _ = lab.create(("factor", True, "remote-read", "employee", "unknown", True, "READ"))
        cancelled = attempts.open("api-cancelled")
        receipt = attempts.cancel(cancelled.event_id)
        history = lab.service.history(approved.session_id, lab.principal)

        def post(event, evidence=None):
            body = {"event": event.model_dump(mode="json")}
            if evidence is not None:
                body["evidence"] = evidence.model_dump(mode="json")
            response = client.post(path, headers=headers, json=body)
            assert response.status_code == 200, response.text
            return response.json()

        assert client.post(path, json={"event": cancelled.model_dump(mode="json")}).status_code == 401
        assert post(approved.event, approved) == {"disposition": "cleared"}
        assert post(restricted.event, restricted) == {"disposition": "confirmed"}
        assert post(cancelled, receipt) == {"disposition": "cleared"}
        assert post(cancelled) == {"disposition": "needs_evidence"}
        assert post(approved.event, receipt) == {"disposition": "needs_evidence"}
        assert lab.service.history(approved.session_id, lab.principal) == history

        lab.registry["sources"][-1]["enabled"] = False
        lab.save_registry()
        assert post(cancelled, receipt) == {"disposition": "needs_evidence"}
        settings.api_key_roles = "viewer"
        assert client.post(path, headers=headers, json={"event": cancelled.model_dump(mode="json")}).status_code == 403

        settings.api_key_roles = "analyst"

        def resolve_after_caller_withdrawal(*args):
            result = resolve_auth_alert(*args)
            settings.api_key_sha256 = SecretStr(sha256(b"rotated-local-fixture").hexdigest())
            return result

        monkeypatch.setattr("app.zero_trust_api.resolve_auth_alert", resolve_after_caller_withdrawal)
        response = client.post(path, headers=headers, json={
            "event": approved.event.model_dump(mode="json"), "evidence": approved.model_dump(mode="json"),
        })
        assert response.status_code == 401
