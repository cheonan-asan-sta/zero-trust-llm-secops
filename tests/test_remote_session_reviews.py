import asyncio
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.grounded_prompting import grounded_input, grounded_system_instructions
from app.security import Principal, Role, get_principal
from app.services import remote_session_reviews as review_module
from app.services.behavior_context import ContextInvalid
from app.services.behavior_context_store import BehaviorContextStore, ContextRecordConflict
from app.services.remote_session_reviews import RemoteSessionReview, RemoteSessionReviewService
from app.services.session_analysis_evidence import collect_session_evidence
from app.services.trusted_signals import SignalRejected
from app.services.zero_trust import SessionConflict, SessionMissing
from app.zero_trust_api import zero_trust_router
from scripts.local_session_analysis_lab import SCENARIOS, LocalSessionAnalysisLab


def test_recovery_can_import_zero_trust_before_api_startup():
    # An already initialized app in the pytest process would hide import cycles.
    subprocess.run(
        [sys.executable, "-c", "from app.services.zero_trust import JournalUnavailable, ZeroTrustOperations"],
        check=True,
        timeout=30,
    )


@pytest.fixture
def lab(tmp_path):
    authority = LocalSessionAnalysisLab(tmp_path / "authority")
    reviews = RemoteSessionReviewService(BehaviorContextStore(tmp_path / "reviews.sqlite3"), authority.service)
    responder = Principal("independent-responder", "local-lab", frozenset({Role.RESPONDER}), "api_key")
    scenario = next(item for item in SCENARIOS if item[0] == "permitted_team")
    signal, context = authority.create(scenario)
    return authority, reviews, responder, signal, context


def check_caller():
    return None


@pytest.mark.parametrize("decision", ["approved", "denied"])
def test_review_is_bound_to_current_signed_input_and_is_advisory(lab, decision):
    authority, reviews, responder, signal, context = lab
    before = authority.service.history(signal.session_id, authority.principal)
    values = RemoteSessionReview(expected_version=1, decision=decision)
    assert reviews.attach(context, signal, authority.principal) is context
    assert not reviews.record(signal.session_id, values, responder, check_caller)["duplicate"]
    assert reviews.record(signal.session_id, values, responder, check_caller)["duplicate"]
    result = reviews.attach(context, signal, authority.principal)
    payload = json.loads(grounded_input(signal.event, result)[0]["content"])
    assert payload["evidence_catalog"]["verified_session.remote_review.decision"] == decision
    assert "authenticated server responder" in grounded_system_instructions(signal.event, result)
    assert result.for_event(signal.event)["not_an_access_grant"]
    assert authority.service.history(signal.session_id, authority.principal) == before
    refreshed = signal.event.model_copy(update={"event_id": "fresh-event", "timestamp": datetime.now(UTC)})
    newest = authority.sign(refreshed, signal.session_id, expected_version=1)
    authority.service.evaluate_signed(newest, authority.principal)
    latest = collect_session_evidence(authority.service, newest, authority.principal)
    assert reviews.attach(latest, newest, authority.principal) is latest
    with pytest.raises(SessionConflict):
        collect_session_evidence(authority.service, signal, authority.principal)


def test_conflicting_or_unauthorized_review_does_not_replace_record(lab):
    authority, reviews, responder, signal, _ = lab
    body = RemoteSessionReview(expected_version=1, decision="approved")
    with pytest.raises(ContextInvalid):
        reviews.record(signal.session_id, body, authority.principal, check_caller)
    other_tenant = Principal("other", "different", frozenset({Role.RESPONDER}), "api_key")
    with pytest.raises(SessionMissing):
        reviews.record(signal.session_id, body, other_tenant, check_caller)
    analyst = Principal("another", "local-lab", frozenset({Role.ANALYST}), "api_key")
    with pytest.raises(SignalRejected):
        reviews.record(signal.session_id, body, analyst, check_caller)
    with pytest.raises(ContextInvalid):
        reviews.record(signal.session_id, body.model_copy(update={"expected_version": 2}), responder, check_caller)
    reviews.record(signal.session_id, body, responder, check_caller)
    with pytest.raises(ContextRecordConflict):
        reviews.record(signal.session_id, body.model_copy(update={"decision": "denied"}), responder, check_caller)


def test_review_routes_and_withdrawal_during_bound_analysis(lab, monkeypatch):
    import app.main as api

    authority, reviews, responder, signal, _ = lab
    app = FastAPI()
    app.include_router(zero_trust_router(authority.service, remote_session_reviews=reviews))

    def get_responder(request: Request):
        request.state.authentication_revalidator = check_caller
        return responder

    app.dependency_overrides[get_principal] = get_responder
    client = TestClient(app)
    path = f"/zero-trust/sessions/{signal.session_id}/remote-review"
    saved = client.put(path, json={"expected_version": 1, "decision": "denied"})
    assert saved.status_code == 200
    monkeypatch.setattr(api, "zero_trust_operations", authority.service)
    monkeypatch.setattr(api, "remote_session_reviews", reviews)
    context = api._bound_verification_context(signal, authority.principal, None)
    assert context.for_event(signal.event)["remote_review"]["decision"] == "denied"
    assert client.post(f"{path}/1/withdraw", json={"reason": "Review withdrawn"}).status_code == 200
    with pytest.raises(ValueError, match="changed during analysis"):
        asyncio.run(context.revalidate(signal.event))
    fresh = api._bound_verification_context(signal, authority.principal, None)
    assert "remote_review" not in fresh.for_event(signal.event)
    future = context.expires_at + timedelta(seconds=1)
    with pytest.raises(SignalRejected):
        context.for_event(signal.event, now=future)


def test_short_review_expires_independently_without_extending_on_replay(lab, monkeypatch):
    authority, reviews, responder, signal, context = lab
    started = datetime.now(UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.current if tz else cls.current.replace(tzinfo=None)

    Clock.current = started
    monkeypatch.setattr(review_module, "datetime", Clock)
    check = RemoteSessionReview(expected_version=1, decision="approved", valid_for_seconds=2)
    assert reviews.status(context, signal, authority.principal) == "missing"
    reviews.record(signal.session_id, check, responder, check_caller)
    assert reviews.status(context, signal, authority.principal) == "ready"
    attached = reviews.attach(context, signal, authority.principal)
    assert attached.expires_at == started + timedelta(seconds=2) < context.expires_at
    Clock.current += timedelta(seconds=2)
    assert reviews.record(signal.session_id, check, responder, check_caller)["duplicate"]
    assert reviews.status(context, signal, authority.principal) == "expired"
    assert reviews.attach(context, signal, authority.principal) is context
