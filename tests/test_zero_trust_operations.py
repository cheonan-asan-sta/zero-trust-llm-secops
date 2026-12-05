import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import app
from app.models import EventAction, SecurityEvent
from app.scenarios import synthetic_events
from app.security import Principal, Role, get_principal
from app.services.policy_comparison import compare_policy
from app.services.zero_trust import (
    JournalUnavailable,
    SessionConflict,
    SessionMissing,
    ZeroTrustOperations,
)
from app.zero_trust_models import (
    PolicyComparisonRequest,
    ProtectedAccessRequest,
    SessionEvaluationRequest,
    SessionRevocationRequest,
)

NOW = datetime.now(UTC)
PRINCIPAL = Principal("operator-a", "tenant-a", frozenset({Role.ADMIN}), "api_key")


def event(event_id="zt-event-1", *, when=NOW, **updates):
    data = synthetic_events()[0].model_dump(mode="json", exclude={"ground_truth"})
    data.update(event_id=event_id, timestamp=when)
    data["user"].update(role="employee", active=True)
    data["resource"].update(resource_id="zt-demo-documents", required_role=None)
    data["auth_context"].update(authentication_result="success", mfa="success")
    for key, value in updates.items():
        if isinstance(value, dict):
            data[key].update(value)
        else:
            data[key] = value
    return SecurityEvent.model_validate(data)


def evaluate(service, e=None, version=0, session_id="session-a", principal=PRINCIPAL, now=NOW):
    return service.evaluate(SessionEvaluationRequest(
        session_id=session_id, expected_version=version, event=e or event(),
    ), principal, now=now)


def access(service, token, *, principal=PRINCIPAL, now=NOW, resource="zt-demo-documents"):
    return service.access(ProtectedAccessRequest(
        session_id="session-a", resource_id=resource, action="READ", grant_token=token,
    ), principal, now=now)


@pytest.fixture
def service(tmp_path):
    return ZeroTrustOperations(tmp_path / "zt.sqlite3")


def test_allow_is_scoped_single_use_and_only_hash_is_persisted(service):
    result = evaluate(service)
    assert result.session.decision == "ALLOW"
    assert result.session.grant_expires_at <= NOW + timedelta(seconds=60)
    assert not access(service, result.grant_token, resource="zt-demo-vault").allowed
    assert access(service, result.grant_token).allowed
    assert not access(service, result.grant_token).allowed
    with sqlite3.connect(service.path) as conn:
        assert all(result.grant_token not in row[0] for row in conn.execute("SELECT payload FROM journal"))


def test_risk_change_revokes_previous_unconsumed_grant_and_cannot_self_reset(service):
    first = evaluate(service)
    second = evaluate(service, event("zt-event-2", when=NOW + timedelta(seconds=1),
                                    device={"security_posture": "compromised"}), version=1)
    assert second.session.status == "REVOKED"
    assert second.grant_token is None
    assert not access(service, first.grant_token).allowed
    recovered = evaluate(service, event("zt-event-3", when=NOW + timedelta(seconds=2)), version=2)
    assert recovered.session.decision == "DENY"
    assert "SESSION_ALREADY_REVOKED" in recovered.session.reason_codes


@pytest.mark.parametrize("updates,decision,reason", [
    ({"auth_context": {"mfa": "unknown"}}, "STEP_UP", "FRESH_MFA_REQUIRED"),
    ({"auth_context": {"authentication_result": "unknown"}}, "HOLD", "SIGNAL_INCOMPLETE"),
    ({"auth_context": {"authentication_result": "failure"}}, "DENY", "IDENTITY_DENIED"),
    ({"user": {"active": False}}, "DENY", "IDENTITY_DENIED"),
    ({"device": {"managed": False}}, "DENY", "MANAGED_DEVICE_REQUIRED"),
    ({"device": {"security_posture": "unknown"}}, "HOLD", "SIGNAL_INCOMPLETE"),
    ({"user": {"role": "guest"}}, "DENY", "RESOURCE_SCOPE_DENIED"),
    ({"action": "ADMIN"}, "DENY", "RESOURCE_SCOPE_DENIED"),
    ({"resource": {"resource_id": "not-registered"}}, "DENY", "RESOURCE_NOT_REGISTERED"),
])
def test_explicit_policy_checks_fail_closed(service, updates, decision, reason):
    result = evaluate(service, event(**updates))
    assert result.session.decision == decision
    assert reason in result.session.reason_codes
    assert result.grant_token is None


def test_client_cannot_lower_server_resource_sensitivity_or_requirements(service):
    result = evaluate(service, event(resource={"resource_id": "zt-demo-vault", "sensitivity": "public",
                                             "required_role": "employee"}))
    assert result.session.decision == "DENY"
    assert "RESOURCE_SCOPE_DENIED" in result.session.reason_codes
    assert "resource.sensitivity" in result.session.evidence


@pytest.mark.parametrize("offset", [-301, 31])
def test_stale_or_future_signals_do_not_authorize(service, offset):
    result = evaluate(service, event(when=NOW + timedelta(seconds=offset)))
    assert result.session.decision == "HOLD"
    assert result.grant_token is None


def test_ip_change_forces_step_up_even_on_office_network(service):
    first = evaluate(service)
    second = evaluate(service, event("zt-event-2", when=NOW + timedelta(seconds=1),
                                    network={"ip": "192.0.2.45", "access_method": "office"}), version=1)
    assert second.session.decision == "STEP_UP"
    assert not access(service, first.grant_token).allowed


def test_duplicate_is_idempotent_without_reissuing_grant_and_changed_replay_conflicts(service):
    first = evaluate(service)
    replay = evaluate(service)
    assert replay.duplicate and replay.session.version == 1 and replay.grant_token is None
    assert service.integrity()["verified_entries"] == 1
    with pytest.raises(SessionConflict):
        evaluate(service, event(user={"active": False}), version=1)
    assert access(service, first.grant_token).allowed


def test_order_identity_version_and_cross_session_replay_conflicts(service):
    evaluate(service)
    bad = [
        (event("old", when=NOW - timedelta(seconds=1)), 1, "session-a"),
        (event("wrong-version", when=NOW + timedelta(seconds=1)), 0, "session-a"),
        (event("other-device", when=NOW + timedelta(seconds=1), device={"device_id": "other"}), 1, "session-a"),
        (event(), 0, "session-b"),
    ]
    for item, version, session_id in bad:
        with pytest.raises(SessionConflict):
            evaluate(service, item, version=version, session_id=session_id)
    assert service.history("session-a", PRINCIPAL)[-1].version == 1


def test_tenant_and_operator_binding_and_restart(service):
    first = evaluate(service)
    other_tenant = Principal("operator-a", "tenant-b", PRINCIPAL.roles, "api_key")
    other_operator = Principal("operator-b", "tenant-a", PRINCIPAL.roles, "api_key")
    assert service.sessions(other_tenant) == []
    with pytest.raises(SessionMissing):
        service.history("session-a", other_tenant)
    assert not access(service, first.grant_token, principal=other_tenant).allowed
    assert not access(service, first.grant_token, principal=other_operator).allowed
    restored = ZeroTrustOperations(service.path)
    assert access(restored, first.grant_token).allowed


def test_expired_grant_cannot_access_and_policy_change_invalidates_grant(service):
    first = evaluate(service)
    assert not access(service, first.grant_token, now=NOW + timedelta(seconds=61)).allowed
    service.policy_digest = "0" * 64
    assert not access(service, first.grant_token).allowed


def test_operator_revocation_and_audit_round_trip(service):
    first = evaluate(service)
    result = service.revoke("session-a", SessionRevocationRequest(expected_version=1, note="검토 후 회수"),
                            PRINCIPAL, now=NOW + timedelta(seconds=1))
    assert result.version == 2 and result.status == "REVOKED"
    assert not access(service, first.grant_token).allowed
    assert len(ZeroTrustOperations(service.path).history("session-a", PRINCIPAL)) == 2


def test_journal_tampering_blocks_evaluation_access_and_readiness(service):
    first = evaluate(service)
    with sqlite3.connect(service.path) as conn:
        conn.execute("UPDATE journal SET payload=replace(payload,'POLICY_SATISFIED','TAMPERED') WHERE seq=1")
    assert not service.integrity()["ok"]
    with pytest.raises(JournalUnavailable):
        access(service, first.grant_token)
    with pytest.raises(JournalUnavailable):
        evaluate(service, event("second", when=NOW + timedelta(seconds=1)), version=1)


def test_concurrent_access_consumes_grant_once(service):
    token = evaluate(service).grant_token
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: access(service, token), range(2)))
    assert sum(item.allowed for item in results) == 1


def test_fresh_mfa_recovers_challenge_but_never_reuses_old_capability(service):
    first = evaluate(service)
    challenged = evaluate(service, event("mfa-missing", when=NOW + timedelta(seconds=1),
                                        auth_context={"mfa": "unknown"}), version=1)
    assert challenged.session.decision == "STEP_UP"
    assert not access(service, first.grant_token).allowed
    recovered = evaluate(service, event("mfa-verified", when=NOW + timedelta(seconds=2)), version=2)
    assert recovered.session.decision == "ALLOW"
    assert recovered.grant_token != first.grant_token
    assert access(service, recovered.grant_token).allowed


def test_concurrent_evaluations_do_not_overwrite_each_other(service):
    evaluate(service)
    def update(index):
        try:
            return evaluate(service, event(f"concurrent-{index}", when=NOW + timedelta(seconds=1)), version=1)
        except SessionConflict:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(update, range(2)))
    assert sum(result is not None for result in results) == 1
    assert len(service.history("session-a", PRINCIPAL)) == 2


def test_sigma_high_severity_is_included_in_access_decision(service):
    result = evaluate(service, event(
        action="DOWNLOAD", user={"role": "administrator"},
        resource={"resource_id": "zt-demo-vault", "sensitivity": "public"},
        behavior={"download_volume_mb": 700},
    ))
    assert result.session.matched_rule_ids
    assert result.session.risk_score >= 50
    assert result.session.decision == "DENY"


def test_missing_journal_table_fails_closed(service):
    first = evaluate(service)
    with sqlite3.connect(service.path) as conn:
        conn.execute("DROP TABLE journal")
    with pytest.raises(JournalUnavailable):
        access(service, first.grant_token)
    assert not service.integrity()["ok"]


def test_production_simulation_routes_are_unavailable():
    from fastapi import FastAPI

    from app.zero_trust_api import zero_trust_router

    isolated = FastAPI()
    isolated.include_router(zero_trust_router(None))
    isolated.dependency_overrides[get_principal] = lambda: PRINCIPAL
    with TestClient(isolated) as client:
        assert client.get("/zero-trust/policies").status_code == 404
        assert client.get("/zero-trust/sessions").status_code == 404


def test_policy_comparison_orders_changed_decisions_and_preserves_signal_precedence(service):
    policy = service.policy
    documents = next(row for row in policy.resources if row.resource_id == "zt-demo-documents")
    others = [row for row in policy.resources if row.resource_id != documents.resource_id]
    current = policy.model_copy(update={
        "resources": [documents.model_copy(update={"require_mfa": False}), *others],
    })
    candidate = policy.model_copy(update={"version": "draft-review", "resources": [documents, *others]})
    inputs = [
        event("good-always"),
        event("signal-too-old", when=NOW - timedelta(seconds=400), auth_context={"mfa": "unknown"}),
        event("missing-mfa", auth_context={"mfa": "unknown"}),
    ]
    request = PolicyComparisonRequest(candidate_policy=candidate, events=inputs, evaluated_at=NOW)
    result = compare_policy(current, request)
    assert result == compare_policy(current, request)
    assert result.compared == 3
    assert result.decisions_changed == 1
    assert result.context_changed == 3
    assert result.newly_allowed == 0
    assert result.no_longer_allowed == 1
    assert [row.event_id for row in result.entries] == ["missing-mfa", "good-always", "signal-too-old"]
    changed, unchanged, stale = result.entries
    assert (changed.current.decision, changed.candidate.decision) == ("ALLOW", "STEP_UP")
    assert changed.candidate.reason_codes == ["FRESH_MFA_REQUIRED"]
    assert unchanged.current.decision == unchanged.candidate.decision == "ALLOW"
    assert stale.current.decision == stale.candidate.decision == "HOLD"
    assert "SIGNAL_EXPIRED_OR_FUTURE" in stale.candidate.reason_codes
    assert result.current_policy_sha256 != result.candidate_policy_sha256
    relaxed = compare_policy(candidate, request.model_copy(update={"candidate_policy": current}))
    assert relaxed.newly_allowed == 1
    assert relaxed.no_longer_allowed == 0


def test_policy_preview_never_updates_journal_or_uses_a_live_grant(service):
    from fastapi import FastAPI

    from app.zero_trust_api import zero_trust_router

    live = evaluate(service)
    policy = service.policy.model_dump(mode="json")
    payload = {
        "candidate_policy": policy,
        "events": [event().model_dump(mode="json")],
        "evaluated_at": NOW.isoformat(),
    }
    isolated = FastAPI()
    isolated.include_router(zero_trust_router(service))
    isolated.dependency_overrides[get_principal] = lambda: PRINCIPAL
    with sqlite3.connect(service.path) as conn, TestClient(isolated) as client:
        before = tuple(conn.iterdump())
        endpoint = "/zero-trust/policies/compare"
        active = client.get("/zero-trust/policies")
        assert active.json() == policy
        assert active.headers["etag"] == f'"p1-{service.policy_digest}"'
        payload["expected_current_policy_sha256"] = service.policy_digest
        response = client.post(endpoint, json=payload)
        assert response.status_code == 200
        original = response.json()
        assert original == client.post(endpoint, json=payload).json()
        assert original["decisions_changed"] == original["context_changed"] == 0
        assert original["active_grants_require_reevaluation"] is False
        for resource in policy["resources"]:
            if resource["resource_id"] == live.session.resource_id:
                resource["roles"] = ["security-review"]
        changed = client.post(endpoint, json=payload).json()
        assert changed["entries"][0]["candidate"]["decision"] == "DENY"
        assert changed["entries"][0]["candidate"]["reason_codes"] == ["RESOURCE_SCOPE_DENIED"]
        assert changed["entries"][0]["candidate"]["projected_grant_expires_at"] is None
        assert changed["active_grants_require_reevaluation"] is True
        assert live.grant_token not in str(changed)
        assert client.post(endpoint, json={
            **payload, "expected_current_policy_sha256": "0" * 64,
        }).status_code == 412
        assert tuple(conn.iterdump()) == before
        assert client.post(endpoint, json={**payload, "events": payload["events"] * 2}).status_code == 422
        assert client.post(endpoint, json={
            **payload, "evaluated_at": NOW.replace(tzinfo=None).isoformat(),
        }).status_code == 422
        edge = datetime.max.replace(tzinfo=UTC)
        assert client.post(endpoint, json={
            **payload, "events": [event(when=edge).model_dump(mode="json")],
            "evaluated_at": edge.isoformat(),
        }).status_code == 422
        isolated.dependency_overrides[get_principal] = lambda: Principal(
            "viewer", "local", frozenset({Role.VIEWER}), "api_key",
        )
        assert client.post(endpoint, json=payload).status_code == 403
    assert access(service, live.grant_token).allowed
    assert not access(service, live.grant_token).allowed


def test_policy_comparison_reports_changed_resources_with_no_request_coverage(service):
    current = service.policy
    documents = next(row for row in current.resources if row.resource_id == "zt-demo-documents")
    extra_resource = documents.model_copy(update={"resource_id": "zt-new-reports"})
    updated_ttl = documents.model_copy(update={"grant_ttl_seconds": documents.grant_ttl_seconds + 1})
    candidate = current.model_copy(update={"resources": [updated_ttl, extra_resource]})
    result = compare_policy(current, PolicyComparisonRequest(
        candidate_policy=candidate, events=[event()], evaluated_at=NOW,
    ))
    changes = {row.resource_id: row for row in result.resource_changes}
    assert result.decisions_changed == 0
    assert result.context_changed == 1
    assert result.entries[0].candidate.projected_grant_expires_at == (
        result.entries[0].current.projected_grant_expires_at + timedelta(seconds=1)
    )
    assert changes["zt-new-reports"].change == "added"
    assert changes["zt-new-reports"].request_count == 0
    assert changes[documents.resource_id].fields == ["grant_ttl_seconds"]
    assert changes[documents.resource_id].relaxed_controls == ["GRANT_TTL_EXTENDED"]
    assert changes[documents.resource_id].request_count == 1
    assert {key for key, row in changes.items() if row.change == "removed"} == {
        row.resource_id for row in current.resources if row.resource_id != documents.resource_id
    }


def test_policy_comparison_flags_relaxed_fields_on_an_unsampled_resource(service):
    current = service.policy
    documents, vault = current.resources
    relaxed_vault = vault.model_copy(update={
        "roles": ["security-review"],
        "actions": [EventAction.READ, EventAction.ADMIN],
        "require_mfa": False,
        "require_managed": False,
        "max_signal_age_seconds": 600,
        "grant_ttl_seconds": 60,
        "sensitivity": "internal",
    })
    candidate = current.model_copy(update={"resources": [documents, relaxed_vault]})
    result = compare_policy(current, PolicyComparisonRequest(
        candidate_policy=candidate, events=[event()], evaluated_at=NOW,
    ))
    assert result.decisions_changed == 0
    change, = result.resource_changes
    assert change.resource_id == vault.resource_id
    assert change.request_count == 0
    assert change.relaxed_controls == [
        "ROLE_SCOPE_EXPANDED", "ACTION_SCOPE_EXPANDED", "MFA_REQUIREMENT_REMOVED",
        "MANAGED_DEVICE_REQUIREMENT_REMOVED", "SIGNAL_AGE_EXTENDED", "GRANT_TTL_EXTENDED",
        "RESOURCE_SENSITIVITY_LOWERED",
    ]
    reverse = compare_policy(candidate, PolicyComparisonRequest(
        candidate_policy=current, events=[event()], evaluated_at=NOW,
    ))
    assert reverse.resource_changes[0].relaxed_controls == ["ROLE_SCOPE_EXPANDED", "ACTION_SCOPE_EXPANDED"]


def test_policy_comparison_warns_about_an_existing_grant_even_if_only_version_changes(service, tmp_path):
    issued = evaluate(service)
    draft = service.policy.model_copy(update={"version": "digest-only-change"})
    comparison = compare_policy(service.policy, PolicyComparisonRequest(
        candidate_policy=draft, events=[event()], evaluated_at=NOW,
    ))
    assert comparison.active_grants_require_reevaluation is True
    assert comparison.decisions_changed == comparison.context_changed == 0
    candidate_file = tmp_path / "digest-only-change.json"
    candidate_file.write_text(draft.model_dump_json(), encoding="utf-8")
    after_policy_switch = ZeroTrustOperations(service.path, candidate_file)
    denied = access(after_policy_switch, issued.grant_token)
    assert not denied.allowed
    assert denied.reason_code == "POLICY_CHANGED"
    assert access(service, issued.grant_token).allowed


def test_current_grant_inventory_counts_only_unused_live_current_policy_grants(service, tmp_path):
    def access_issued(result, resource="zt-demo-documents"):
        return service.access(ProtectedAccessRequest(
            session_id=result.session.session_id, resource_id=resource,
            action="READ", grant_token=result.grant_token,
        ), PRINCIPAL, now=NOW)

    active = evaluate(service, event("inventory-active"), session_id="still-usable")
    consumed = evaluate(service, event("inventory-used"), session_id="already-used")
    assert access_issued(consumed).allowed
    assert not access_issued(active, "zt-demo-vault").allowed
    revoked = evaluate(service, event("inventory-revoked"), session_id="revoked-session")
    service.revoke(revoked.session.session_id, SessionRevocationRequest(
        expected_version=1, note="Synthetic operator revocation",
    ), PRINCIPAL, now=NOW)
    earlier = NOW - timedelta(minutes=2)
    timed = evaluate(service, event("inventory-expired", when=earlier), session_id="expired-session", now=earlier)
    assert timed.grant_token
    foreign = Principal("operator-b", "tenant-b", frozenset({Role.ADMIN}), "api_key")
    evaluate(service, event("inventory-foreign"), session_id="other-tenant", principal=foreign)

    original = service.policy.model_copy(update={"version": "older-installation"})
    old_config = tmp_path / "old-policy.json"
    old_config.write_text(original.model_dump_json(), encoding="utf-8")
    older_worker = ZeroTrustOperations(service.path, old_config)
    evaluate(older_worker, event("inventory-old-policy"), session_id="old-policy-session")

    before = service.path.read_bytes()
    inventory = service.current_policy_grants(PRINCIPAL, now=NOW)
    assert inventory.policy_digest_sha256 == service.policy_digest and inventory.measured_at == NOW
    assert inventory.demo_grants == 1 and inventory.verified_grants == 0
    assert inventory.earliest_expires_at == active.session.grant_expires_at
    assert service.current_policy_grants(foreign, now=NOW).demo_grants == 1
    assert service.current_policy_grants(PRINCIPAL, now=active.session.grant_expires_at).demo_grants == 0
    assert service.path.read_bytes() == before
    assert access_issued(active).allowed
    assert service.current_policy_grants(PRINCIPAL, now=NOW).demo_grants == 0


def test_current_grant_inventory_checks_baseline_and_current_caller(service, monkeypatch):
    from fastapi import FastAPI

    from app.zero_trust_api import zero_trust_router

    issued_at = datetime.now(UTC)
    candidate = evaluate(service, event(when=issued_at), now=issued_at)
    isolated = FastAPI()
    isolated.include_router(zero_trust_router(service))
    settings = Settings(
        _env_file=None, app_environment="test", auth_mode="api_key", api_key_tenant_id="tenant-a",
        api_key_roles="analyst", api_key_sha256=sha256(b"synthetic-grant-reader").hexdigest(),
    )
    monkeypatch.setattr("app.security.get_settings", lambda: settings)
    headers = {"X-API-Key": "synthetic-grant-reader"}
    path = "/zero-trust/policies/active-grants"
    params = {"expected_policy_sha256": service.policy_digest}
    with TestClient(isolated) as client:
        assert client.get(path, params=params).status_code == 401
        assert client.get(path, params={"expected_policy_sha256": "0" * 64}, headers=headers).status_code == 412
        response = client.get(path, params=params, headers=headers)
        assert response.status_code == 200
        assert response.json()["demo_grants"] == 1
        assert candidate.grant_token not in response.text and candidate.session.session_id not in response.text
        before = service.path.read_bytes()
        original = service.current_policy_grants

        def read_then_withdraw(principal):
            result = original(principal)
            settings.api_key_roles = "viewer"
            return result

        monkeypatch.setattr(service, "current_policy_grants", read_then_withdraw)
        assert client.get(path, params=params, headers=headers).status_code == 401
        assert client.get(path, params=params, headers=headers).status_code == 403
        assert service.path.read_bytes() == before


def test_current_grant_inventory_does_not_create_a_missing_journal(service, monkeypatch):
    missing = service.path.with_name("missing-inventory.sqlite3")
    monkeypatch.setattr(service, "path", missing)
    with pytest.raises(JournalUnavailable):
        service.current_policy_grants(PRINCIPAL, now=NOW)
    assert not missing.exists()


def test_policy_comparison_cli_verifies_report_without_replacing_it(service, tmp_path):
    from scripts.compare_access_policy import main

    current_path = tmp_path / "current.json"
    request_path = tmp_path / "request.json"
    report_path = tmp_path / "report.json"
    current_path.write_text(service.policy.model_dump_json(), encoding="utf-8")
    documents, vault = service.policy.resources
    candidate = service.policy.model_copy(update={"resources": [
        documents, vault.model_copy(update={"require_mfa": False}),
    ]})
    request = PolicyComparisonRequest(
        candidate_policy=candidate, events=[event()], evaluated_at=NOW,
        expected_current_policy_sha256=service.policy_digest,
    )
    request_path.write_text(request.model_dump_json(), encoding="utf-8")
    inputs = ["--current", str(current_path), "--request", str(request_path)]
    outputs = ["--output", str(report_path)]
    assert main(inputs + outputs) == 0
    previous = report_path.read_bytes()
    verification = ["--verify", str(report_path)]
    assert main(inputs + verification) == 0
    assert main(inputs + outputs) == 2
    legacy = json.loads(previous)
    assert legacy["resource_changes"][0].pop("relaxed_controls") == ["MFA_REQUIREMENT_REMOVED"]
    report_path.write_text(json.dumps(legacy), encoding="utf-8")
    assert main(inputs + verification) == 0
    legacy["resource_changes"][0]["relaxed_controls"] = []
    report_path.write_text(json.dumps(legacy), encoding="utf-8")
    assert main(inputs + verification) == 1
    report_path.write_bytes(previous)
    request_path.write_text(request.model_copy(update={
        "evaluated_at": NOW + timedelta(seconds=1),
    }).model_dump_json(), encoding="utf-8")
    assert main(inputs + verification) == 1
    assert report_path.read_bytes() == previous


def test_policy_comparison_matches_fresh_session_decisions_in_two_local_journals(service, tmp_path):
    current = service.policy
    candidate = current.model_copy(update={
        "version": "policy-parity-draft",
        "resources": [
            resource.model_copy(update={
                "max_signal_age_seconds": 180,
                "roles": ["employee"],
                "require_mfa": False,
            }) if resource.resource_id == "zt-demo-documents" else resource
            for resource in current.resources
        ],
    })
    candidate_file = tmp_path / "candidate.json"
    candidate_file.write_text(candidate.model_dump_json(), encoding="utf-8")
    isolated = ZeroTrustOperations(tmp_path / "candidate.sqlite3", candidate_file)
    events = [
        event(f"policy-case-{index:02}", when=NOW + timedelta(seconds=offset), **updates)
        for index, (offset, updates) in enumerate([
            (0, {}),
            (-179, {}),
            (-180, {}),
            (-299, {}),
            (-300, {}),
            (30, {}),
            (31, {}),
            (0, {"auth_context": {"mfa": "unknown"}}),
            (0, {"auth_context": {"mfa": "failed", "failed_attempts": 1}}),
            (0, {"auth_context": {"authentication_result": "failure"}}),
            (0, {"auth_context": {"authentication_result": "unknown"}}),
            (0, {"device": {"managed": False}}),
            (0, {"device": {"security_posture": "at_risk"}}),
            (0, {"device": {"security_posture": "unknown"}}),
            (0, {"device": {"security_posture": "compromised"}}),
            (0, {"user": {"active": False}}),
            (0, {"user": {"role": "guest"}}),
            (0, {"user": {"role": "administrator"}}),
            (0, {"action": "ADMIN"}),
            (0, {"action": "DOWNLOAD"}),
            (0, {"network": {"location_anomaly": True}}),
            (0, {"network": {"access_method": "vpn"}}),
            (0, {"resource": {"resource_id": "zt-demo-vault"}}),
            (0, {"resource": {"resource_id": "not-registered"}}),
        ])
    ]
    preview = compare_policy(current, PolicyComparisonRequest(
        candidate_policy=candidate, events=events, evaluated_at=NOW,
    ))
    assert preview.compared == 24
    assert preview.newly_allowed == 2
    assert preview.no_longer_allowed == 3
    assert service.integrity()["verified_entries"] == isolated.integrity()["verified_entries"] == 0
    by_id = {item.event_id: item for item in preview.entries}
    for observed in events:
        row = by_id[observed.event_id]
        for journal, decision in [(service, row.current), (isolated, row.candidate)]:
            actual = evaluate(journal, observed, session_id=observed.event_id).session
            assert actual.decision == decision.decision
            assert actual.reason_codes == decision.reason_codes
            assert actual.risk_score == decision.risk_score
            assert actual.matched_rule_ids == decision.matched_rule_ids
            assert actual.grant_expires_at == decision.projected_grant_expires_at


def test_api_closed_loop_and_viewer_cannot_evaluate():
    from uuid import uuid4

    key = "api-" + uuid4().hex
    current = datetime.now(UTC)
    with TestClient(app) as client:
        response = client.post("/zero-trust/sessions/evaluate", json={
            "session_id": key, "expected_version": 0,
            "event": event(key, when=current).model_dump(mode="json"),
        })
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        token = response.json()["grant_token"]
        revoke = client.post(f"/zero-trust/sessions/{key}/revoke", json={
            "expected_version": 1, "note": "manual revocation",
        })
        assert revoke.status_code == 200
        denied = client.post("/zero-trust/protected-access", json={
            "session_id": key, "resource_id": "zt-demo-documents", "action": "READ", "grant_token": token,
        })
        assert denied.status_code == 403 and denied.json()["content"] is None
        try:
            app.dependency_overrides[get_principal] = lambda: Principal(
                "viewer", "local", frozenset({Role.VIEWER}), "api_key",
            )
            assert client.post("/zero-trust/sessions/evaluate", json={
                "session_id": key, "expected_version": 0,
                "event": event().model_dump(mode="json"),
            }).status_code == 403
        finally:
            app.dependency_overrides.pop(get_principal, None)
