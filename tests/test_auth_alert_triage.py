from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings
from app.services.auth_alert_triage import resolve_auth_alert
from app.services.behavior_context_store import ContextStoreUnavailable
from app.zero_trust_api import zero_trust_router
from scripts import local_session_analysis_lab as session_lab
from scripts.evaluate_auth_fanout_holdout import (
    batch,
    new_lab,
    open_operator_client,
    operator_scope,
    record,
)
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


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("seven-denials", "needs_evidence"),
        ("eight-denials", "confirmed"),
        ("repeated-resource", "needs_evidence"),
        ("approved-reads", "needs_evidence"),
        ("later-denials", "needs_evidence"),
    ],
)
def test_triage_uses_prior_distinct_verified_scope_denials(tmp_path, monkeypatch, kind, expected):
    bundle = session_lab.remote_policy_bundle()
    template = next(row for row in bundle["resources"] if row["resource_id"] == "remote-read")
    bundle["resources"].extend(
        {**template, "resource_id": f"separate-resource-{i}",
         "roles": ["employee" if kind == "approved-reads" else "administrator"]}
        for i in range(8)
    )
    monkeypatch.setattr(session_lab, "remote_policy_bundle", lambda: bundle)
    lab = LocalSessionAnalysisLab(tmp_path / "lab")

    def observe_current():
        signal, context = lab.create(
            ("current", False, "remote-team", "employee", "success", True, "REMOTE_ACCESS")
        )
        assert context.for_event(signal.event)["session"]["only_generic_remote_logon_rule_matched"]
        return signal

    signal = observe_current() if kind == "later-denials" else None
    for i in range(7 if kind == "seven-denials" else 8):
        resource = f"separate-resource-{0 if kind == 'repeated-resource' else i}"
        prior, context = lab.create(("prior", False, resource, "employee", "success", True, "READ"))
        assert context.for_event(prior.event)["session"]["decision"] == (
            "ALLOW" if kind == "approved-reads" else "DENY"
        )
    signal = signal or observe_current()
    history = lab.service.history(signal.session_id, lab.principal)
    assert resolve_auth_alert(lab.service, signal.event, signal, lab.principal) == expected
    assert lab.service.history(signal.session_id, lab.principal) == history


@pytest.mark.parametrize(
    ("variant", "disposition"),
    [
        ("no-approval", "confirmed"),
        ("exact-drill", "needs_evidence"),
        ("expired", "confirmed"),
        ("different-device", "confirmed"),
        ("outside-resource", "confirmed"),
        ("outside-window", "confirmed"),
    ],
)
@pytest.mark.parametrize("rate", ["normal", "high"])
def test_fanout_drill_approval_is_exact_and_read_only(tmp_path, monkeypatch, variant, disposition, rate):
    anchor = datetime.now(UTC) - timedelta(seconds=1)
    policy = session_lab.remote_policy_bundle()
    approval = {
        "tenant_id": "local-lab", "operator_id": "local-operator", "user_id": "local-user",
        "device_id": "alternate-device" if variant == "different-device" else "local-device",
        "source_id": "local-session-collector", "remote_resource_id": "remote-team",
        "read_resource_ids": [f"observed-target-{i}" for i in range(8 if variant == "outside-resource" else 9)],
        "valid_from": (anchor - timedelta(seconds=85 if variant == "outside-window" else 120)).isoformat(),
        "valid_until": (anchor if variant == "expired" else anchor + timedelta(minutes=5)).isoformat(),
    }
    if variant != "no-approval":
        policy["fanout_drill_approvals"] = [approval]
    monkeypatch.setattr(session_lab, "remote_policy_bundle", lambda: policy)
    history = batch("scope", 9)
    lab = new_lab(tmp_path, "drill", history)
    case = {"method": "vpn", "rate": rate}
    for index, (kind, offset) in enumerate(history):
        record(lab, "drill", case, index, kind, anchor + timedelta(seconds=offset))
    signal, decision = record(lab, "drill", case, "current", "current", anchor)
    assert decision.decision == ("DENY" if rate == "high" else "STEP_UP")
    before = lab.service.path.read_bytes()
    assert resolve_auth_alert(lab.service, signal.event, signal, lab.principal) == disposition
    assert lab.service.path.read_bytes() == before


@pytest.mark.parametrize("variant", ["valid", "missing", "expired", "scope-mismatch", "revoked", "late", "unavailable"])
def test_operator_approval_flows_to_auth_alert_api(tmp_path, monkeypatch, variant):
    anchor = datetime.now(UTC) - timedelta(seconds=1)
    history = batch("scope", 9)
    lab = new_lab(tmp_path, "approval", history)
    case = {"method": "vpn", "rate": "high"}
    scope = operator_scope(lab, anchor, [f"observed-target-{i}" for i in range(9)])
    if variant == "expired":
        scope["valid_until"] = anchor.isoformat()
    if variant == "scope-mismatch":
        scope["read_resource_ids"].pop()
    approval_at = anchor if variant == "late" else anchor - timedelta(minutes=4)
    path = "/zero-trust/auth-alerts/fanout-approvals/drill-001"
    with ExitStack() as stack:
        client, collector, responder, store = open_operator_client(lab, stack, lambda: approval_at)
        if variant != "missing":
            assert client.put(path, headers=collector, json=scope).status_code == 403
            wrong_tenant = {**scope, "tenant_id": "different-tenant"}
            assert client.put(path, headers=responder, json=wrong_tenant).status_code == 401
            approved = client.put(path, headers=responder, json=scope)
            assert approved.status_code == (422 if variant == "late" else 200), approved.text
            if variant != "late":
                assert approved.json()["approved_by"] == "drill-responder"
                assert client.put(path, headers=responder, json=scope).json()["duplicate"]
                assert store.read(lab.principal.tenant_id)[0]["actor"] == "drill-responder"
        for i, (kind, offset) in enumerate(history):
            record(lab, "approval", case, i, kind, anchor + timedelta(seconds=offset))
        signal, current = record(lab, "approval", case, "current", "current", anchor)
        assert current.decision == "DENY"
        body = {"event": signal.event.model_dump(mode="json"), "evidence": signal.model_dump(mode="json")}
        before = lab.service.path.read_bytes()
        if variant == "unavailable":
            def unavailable():
                raise ContextStoreUnavailable("fixture store unavailable")

            monkeypatch.setattr(store, "transaction", unavailable)
        if variant == "revoked":
            assert client.post("/zero-trust/auth-alerts/triage", headers=collector, json=body).json() == {
                "disposition": "needs_evidence"
            }
            approval_at = datetime.now(UTC)
            assert client.post(f"{path}/revoke", headers=responder, json={"reason": "Drill cancelled"}).json()["revoked"]
        response = client.post("/zero-trust/auth-alerts/triage", headers=collector, json=body)
        assert response.status_code == 200, response.text
        assert response.json() == {"disposition": "needs_evidence" if variant == "valid" else "confirmed"}
        assert lab.service.path.read_bytes() == before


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
