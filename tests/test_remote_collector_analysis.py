from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app import main, security
from app.analyzers import HybridAnalyzer, RuleBasedAnalyzer
from app.config import Settings
from app.models import RecommendedAction, RiskLevel, ViolationType
from app.services.audit import AuditStore
from app.services.behavior_context_store import BehaviorContextStore
from app.services.login_delivery import lock_login_delivery
from app.services.remote_session_reviews import RemoteSessionReview, RemoteSessionReviewService
from app.services.sigma import SigmaEngine, get_sigma_engine
from app.services.sqlite_audit import SQLiteAuditStore
from app.zero_trust_api import install_zero_trust_error_handlers, zero_trust_router
from app.zero_trust_models import SessionRevocationRequest
from scripts.compare_llm_grounded import compare_rows
from scripts.evaluate_llm_grounded import prediction
from scripts.local_keycloak_evidence_collector import LocalKeycloakEvidenceCollector, ObservedSignIn
from scripts.local_session_analysis_lab import LocalSessionAnalysisLab


@pytest.fixture
def remote_gateway(tmp_path, monkeypatch):
    lab = LocalSessionAnalysisLab(tmp_path / "remote")
    config = Settings(
        _env_file=None,
        app_environment="test",
        analyzer_mode="rule",
        oidc_issuer="http://127.0.0.1:18080/realms/acceptance",
    )
    audit = AuditStore(tmp_path / "audit.jsonl")
    def collector_principal(request: Request):
        request.state.authentication_revalidator = lambda: None
        return lab.principal

    with patch.dict(main.app.dependency_overrides, {security.get_principal: collector_principal}):
        monkeypatch.setattr(main, "get_settings", lambda: config)
        monkeypatch.setattr(main, "get_analyzer", RuleBasedAnalyzer)
        monkeypatch.setattr(main, "zero_trust_operations", lab.service)
        monkeypatch.setattr(main, "remote_session_reviews", None)
        monkeypatch.setattr(main, "audit_store", audit)
        policy = FastAPI()
        policy.dependency_overrides[security.get_principal] = lambda: lab.principal
        policy.include_router(zero_trust_router(lab.service))
        install_zero_trust_error_handlers(policy)
        with TestClient(main.app) as analysis, TestClient(policy) as enforcement:

            def dispatch(request):
                gateway = enforcement if request.url.path.startswith("/zero-trust/") else analysis
                return gateway.request(
                    request.method,
                    request.url.path,
                    params=request.url.params,
                    content=request.content,
                    headers={k: v for k, v in request.headers.items() if k != "host"},
                )

            with httpx.Client(
                base_url="http://gateway", transport=httpx.MockTransport(dispatch)
            ) as gateway:
                collector = LocalKeycloakEvidenceCollector(lab, config, None)
                yield lab, collector, gateway, audit


# Local scenario intent is fixed before signing, policy decisions, or detection.
REMOTE_CASES = (
    ("active-approval", "remote-team", "success", "direct", False),
    ("step-up", "remote-team", "success", "first-review", False),
    ("optional-mfa", "remote-no-mfa", "unknown", "direct", False),
    ("bound-mfa", "remote-team", "success", "bound", False),
    ("required-mfa-missing", "remote-team", "unknown", "direct", True),
    ("scope-denied", "remote-read", "success", "direct", True),
    ("wrong-mfa-challenge", "remote-team", "success", "wrong", True),
    ("revoked", "remote-team", "success", "revoked", True),
)


@pytest.mark.parametrize(
    "statuses, calls",
    [(["missing", "ready"], 2), (["expired"], 1), (["withdrawn"], 1), (["unavailable"], 1)],
)
def test_review_poll_stops_at_the_first_terminal_status(monkeypatch, statuses, calls):
    from scripts import local_keycloak_evidence_collector as module

    now = [0.0]
    monkeypatch.setattr(module, "monotonic", lambda: now[0])
    monkeypatch.setattr(module, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    requests = []

    def status(request):
        requests.append(request)
        return httpx.Response(200, json={"status": statuses[len(requests) - 1]})

    signal = SimpleNamespace(expires_at=datetime.now(UTC) + timedelta(minutes=2))
    with httpx.Client(base_url="http://gateway", transport=httpx.MockTransport(status)) as remote:
        LocalKeycloakEvidenceCollector._wait_for_remote_review(remote, {}, {}, signal, 3)
    assert len(requests) == calls
    assert all(r.url.path == "/analysis/verified-session/review-status" for r in requests)


def test_missing_review_wait_is_bounded_and_leaves_time_for_analysis(monkeypatch):
    from scripts import local_keycloak_evidence_collector as module

    now = [0.0]
    monkeypatch.setattr(module, "monotonic", lambda: now[0])
    monkeypatch.setattr(module, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    requests = []

    def missing(request):
        requests.append(request)
        return httpx.Response(200, json={"status": "missing"})

    with httpx.Client(base_url="http://gateway", transport=httpx.MockTransport(missing)) as remote:
        short = SimpleNamespace(expires_at=datetime.now(UTC) + timedelta(seconds=10))
        LocalKeycloakEvidenceCollector._wait_for_remote_review(remote, {}, {}, short, 15)
        assert not requests
        long = SimpleNamespace(expires_at=datetime.now(UTC) + timedelta(minutes=2))
        LocalKeycloakEvidenceCollector._wait_for_remote_review(remote, {}, {}, long, 0.5)
    assert len(requests) == 2 and now[0] == 0.5


def test_new_remote_cohort_preserves_detections_and_uses_current_session_proof(remote_gateway):
    lab, collector, gateway, audit = remote_gateway
    rule = RuleBasedAnalyzer()
    before, after = [], []
    active_policy_rules = SigmaEngine(
        [
            rule
            for rule in get_sigma_engine().approved_rules
            if rule.summary.rule_id != "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"
        ],
        [],
    )
    for profile in range(5):
        for family, resource, mfa, flow, threat in REMOTE_CASES:
            key = f"collector-{profile}-{family}"
            event = collector.attempts.open(key, action="REMOTE_ACCESS", resource_id=resource)
            event.network = event.network.model_copy(
                update={
                    "ip": f"198.51.100.{30 + profile}",
                    "access_method": "vpn"
                    if flow == "direct" and family == "active-approval"
                    else "remote",
                }
            )
            event.auth_context = event.auth_context.model_copy(
                update={"authentication_result": "success", "mfa": mfa}
            )
            if flow in {"bound", "wrong", "revoked"}:
                first = lab.service.evaluate_signed(lab.sign(event, key), lab.principal).session
                previous = first
                challenge = None
                if flow == "revoked":
                    previous = lab.service.revoke(
                        key,
                        SessionRevocationRequest(
                            expected_version=first.version, note="Local test withdrawal"
                        ),
                        lab.principal,
                    )
                else:
                    assert first.challenge_id
                    challenge = first.challenge_id if flow == "bound" else "a" * 64
                event = event.model_copy(
                    update={
                        "event_id": key + "-next",
                        "timestamp": max(
                            datetime.now(UTC), first.observed_at + timedelta(microseconds=1)
                        ),
                    }
                )
                signed = lab.sign(event, key, previous.version, challenge_id=challenge)
            else:
                signed = lab.sign(event, key)
            observed = ObservedSignIn(httpx.Response(200), event, signed)
            # Exercise a second lab policy without the generic remote-logon step-up.
            configured_rules = (
                patch("app.services.zero_trust.get_sigma_engine", return_value=active_policy_rules)
                if family == "active-approval"
                else nullcontext()
            )
            with configured_rules:
                evaluation, result = collector.analyze_remote_sign_in(observed, gateway, headers={})
            assert evaluation is not None
            snapshot = result.verification_context
            assert snapshot["session"]["version"] == evaluation.session.version
            assert (
                snapshot["session"]["input_digest_sha256"] == evaluation.session.input_digest_sha256
            )
            assert snapshot["signal"]["mfa_observation"] == mfa
            assert snapshot["session"]["same_scope_mfa_response_verified"] is (flow == "bound")
            if family == "active-approval":
                assert snapshot["session"]["approval_currently_usable"]
                assert (
                    "verified_session.session.approval_currently_usable"
                    in result.assessment.evidence
                )
            if flow == "bound":
                assert not snapshot["session"]["approval_currently_usable"]
            assert result.assessment.requires_human_review
            saved = audit.get(event.event_id, lab.principal.tenant_id)
            assert saved is not None and saved.verification_context == snapshot
            assert lab.service.history(key, lab.principal)[-1] == evaluation.session
            before.append(
                {"id": key, "truth": threat, "prediction": prediction(rule.assess(event))}
            )
            after.append({"id": key, "truth": threat, "prediction": prediction(result.assessment)})

    metrics = compare_rows(before, after)
    print(metrics)
    assert metrics["no_lost_detections"] and metrics["no_new_false_positives"]
    assert metrics["candidate"]["recall"] >= 0.95
    assert metrics["candidate"]["F1"] >= 0.95


def test_missing_and_rejected_proof_do_not_create_a_verified_result(remote_gateway):
    lab, collector, gateway, audit = remote_gateway
    event = collector.attempts.open("unsigned-remote", action="REMOTE_ACCESS")
    missing = ObservedSignIn(httpx.Response(503), event, None)
    evaluation, result = collector.analyze_remote_sign_in(missing, gateway, headers={})
    assert evaluation is None and result.verification_context is None
    assert result.assessment == RuleBasedAnalyzer().assess(event)

    event = event.model_copy(update={"event_id": "rejected-remote"})
    signed = lab.sign(event, event.event_id)
    changed = replace(missing, signal=signed)
    with pytest.raises(ValueError, match="does not match"):
        collector.analyze_remote_sign_in(changed, gateway, headers={})

    lab.registry["sources"].clear()
    lab.save_registry()
    with pytest.raises(httpx.HTTPStatusError) as err:
        collector.analyze_remote_sign_in(replace(changed, event=event), gateway, headers={})
    assert err.value.response.status_code == 401
    assert audit.get(event.event_id, lab.principal.tenant_id) is None


def test_revocation_between_evaluation_and_analysis_uses_the_new_restriction(remote_gateway):
    lab, collector, gateway, audit = remote_gateway
    event = collector.attempts.open(
        "interleaved-remote", action="REMOTE_ACCESS", resource_id="remote-team"
    )
    event.auth_context = event.auth_context.model_copy(
        update={"authentication_result": "success", "mfa": "success"}
    )
    signal = lab.sign(event, event.event_id)
    post = gateway.post
    paths = []

    def withdraw_after_evaluation(path, **kwargs):
        paths.append(path)
        response = post(path, **kwargs)
        if path == "/zero-trust/signals/evaluate":
            lab.service.revoke(
                signal.session_id,
                SessionRevocationRequest(
                    expected_version=response.json()["session"]["version"],
                    note="Revoked between evaluation and detection",
                ),
                lab.principal,
            )
        return response

    with patch.object(gateway, "post", withdraw_after_evaluation):
        initial, result = collector.analyze_remote_sign_in(
            ObservedSignIn(httpx.Response(200), event, signal), gateway, headers={}
        )
    snapshot = result.verification_context
    assert initial.session.version < snapshot["session"]["version"]
    assert snapshot["session"]["status"] == "REVOKED"
    assert not snapshot["session"]["approval_currently_usable"]
    assert result.assessment.violation_type == "ACCESS_POLICY_VIOLATION"
    assert paths == [
        "/zero-trust/signals/evaluate", "/analysis/verified-session/review-status",
        "/analysis/verified-session",
    ]
    assert audit.get(event.event_id, lab.principal.tenant_id).verification_context == snapshot


def test_verified_remote_keeps_session_evidence_and_records_hybrid_timeout(
    remote_gateway, monkeypatch
):
    lab, collector, gateway, audit = remote_gateway
    reviewed_events = []

    class TimedOutModel:
        async def analyze_with_evidence(self, event, context):
            reviewed_events.append(context.for_event(event))
            raise TimeoutError()

    settings = main.get_settings().model_copy(update={"openai_prompt_mode": "grounded"})
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    hybrid = HybridAnalyzer(settings, llm=TimedOutModel())
    monkeypatch.setattr(main, "get_analyzer", lambda: hybrid)
    event = collector.attempts.open("verified-hybrid-timeout", action="REMOTE_ACCESS")
    event.auth_context = event.auth_context.model_copy(
        update={"authentication_result": "success", "mfa": "success"}
    )
    signal = lab.sign(event, event.event_id)
    evaluation, result = collector.analyze_remote_sign_in(
        ObservedSignIn(httpx.Response(200), event, signal), gateway, headers={}
    )

    assert evaluation.session.decision == "DENY"
    assert result.assessment.violation_type == "ACCESS_POLICY_VIOLATION"
    assert result.assessment.requires_human_review and result.review_status == "PENDING"
    assert result.hybrid_routing.state == "rule_fallback"
    assert result.hybrid_routing.fallback_reason == "timeout"
    assert reviewed_events == [result.verification_context]
    persisted = audit.get(event.event_id, lab.principal.tenant_id)
    assert persisted.hybrid_routing == result.hybrid_routing
    assert persisted.verification_context == result.verification_context


def _late_review_fixture(remote_gateway, tmp_path, monkeypatch, *, mfa="success"):
    lab, collector, gateway, audit = remote_gateway
    reviews = RemoteSessionReviewService(BehaviorContextStore(tmp_path / "reviews.sqlite3"), lab.service)
    monkeypatch.setattr(main, "remote_session_reviews", reviews)
    responder = security.Principal("independent-responder", lab.principal.tenant_id,
                                   frozenset({security.Role.RESPONDER}), "api_key")
    event = collector.attempts.open("late-review-login", action="REMOTE_ACCESS", resource_id="remote-team")
    event.auth_context = event.auth_context.model_copy(
        update={"authentication_result": "success", "mfa": mfa},
    )
    observed = ObservedSignIn(httpx.Response(200), event, lab.sign(event, "late-review-session"))
    return lab, collector, gateway, audit, reviews, responder, observed


@pytest.mark.parametrize(("decision", "mfa", "initial_threat", "final_threat"), [
    ("approved", "success", False, False),
    ("denied", "success", False, True),
    ("approved", "unknown", True, True),
])
@pytest.mark.parametrize("backend", ["jsonl", "sqlite"])
def test_late_review_refresh_is_idempotent_after_a_lost_reply(
    remote_gateway, tmp_path, monkeypatch, decision, mfa, initial_threat, final_threat, backend,
):
    lab, collector, gateway, audit, reviews, responder, observed = _late_review_fixture(
        remote_gateway, tmp_path, monkeypatch, mfa=mfa,
    )
    if backend == "sqlite":
        audit = SQLiteAuditStore(tmp_path / "analysis.sqlite3")
        monkeypatch.setattr(main, "audit_store", audit)
    post = gateway.post
    delivered = []
    original = []
    assessments = []

    class CountedRule(RuleBasedAnalyzer):
        def assess(self, event):
            assessments.append(event.event_id)
            return super().assess(event)

    def receive(path, **kwargs):
        response = post(path, **kwargs)
        if path != "/analysis/verified-session":
            return response
        assert response.status_code == 200, response.text
        if not kwargs.get("params"):
            original.append(response.json())
            reviews.record(observed.signal.session_id,
                           RemoteSessionReview(expected_version=1, decision=decision),
                           responder, lambda: None)
        else:
            delivered.append(response.json())
            if len(delivered) == 1:
                raise httpx.ReadError("local test dropped the already committed reply")
        return response

    monkeypatch.setattr(main, "get_analyzer", CountedRule)
    monkeypatch.setattr("scripts.local_keycloak_evidence_collector.sleep", lambda _seconds: None)
    with patch.object(gateway, "post", receive):
        evaluation, result = collector.analyze_remote_sign_in(
            observed, gateway, headers={}, review_wait_seconds=0, review_followup_seconds=1,
        )
    assert len(original) == 1
    initial = main.AnalysisResult.model_validate(original[0])
    assert "remote_review" not in initial.verification_context
    assert len(delivered) == 2 and delivered[0] == delivered[1]
    assert assessments == [observed.event.event_id] * 2
    assert result.analysis_id != initial.analysis_id
    assert result.remote_review_followup_of == initial.analysis_id
    assert result.verification_context["remote_review"]["decision"] == decision
    assert (initial.assessment.violation_type != "NORMAL") is initial_threat
    assert (result.assessment.violation_type != "NORMAL") is final_threat
    if decision == "denied":
        assert "verified_session.remote_review.decision" in result.assessment.evidence
        assert "remote_review_denied" in result.verified_review_controls.restrictions
    assert result.assessment.requires_human_review
    assert lab.service.history(observed.signal.session_id, lab.principal) == [evaluation.session]
    assert audit.get(observed.event.event_id, lab.principal.tenant_id).analysis_id == result.analysis_id
    assert len(audit.recent(10, lab.principal.tenant_id)) == 2
    assert audit.recorded_analyses({initial.analysis_id, result.analysis_id}) == {
        initial.analysis_id: initial, result.analysis_id: result,
    }

    body = observed.signal.model_dump(mode="json")
    with lock_login_delivery(audit.path, result.analysis_id):
        busy = post("/analysis/verified-session", json=body, params={"followup_of": initial.analysis_id})
        assert busy.status_code == 429
    foreign = post("/analysis/verified-session", json=body, params={"followup_of": "a" * 32})
    assert foreign.status_code == 404
    reviews.withdraw(observed.signal.session_id, 1, "No longer effective", responder, lambda: None)
    rejected = post("/analysis/verified-session", json=body, params={"followup_of": initial.analysis_id})
    assert rejected.status_code == 409
    assert len(audit.recent(10, lab.principal.tenant_id)) == 2


@pytest.mark.parametrize("state", ["withdrawn", "expired"])
def test_review_no_longer_current_between_poll_and_followup_keeps_initial_analysis(
    remote_gateway, tmp_path, monkeypatch, state,
):
    lab, collector, gateway, audit, reviews, responder, observed = _late_review_fixture(
        remote_gateway, tmp_path, monkeypatch,
    )
    post = gateway.post
    attempts = []
    from app.services import remote_session_reviews as review_module

    class ReviewClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=31)

    def invalidate_after_poll(path, **kwargs):
        if kwargs.get("params"):
            if state == "withdrawn":
                reviews.withdraw(observed.signal.session_id, 1, "Withdrawn before follow-up",
                                 responder, lambda: None)
            else:
                monkeypatch.setattr(review_module, "datetime", ReviewClock)
        response = post(path, **kwargs)
        if path == "/analysis/verified-session":
            attempts.append(response.status_code)
            if not kwargs.get("params"):
                reviews.record(observed.signal.session_id,
                               RemoteSessionReview(expected_version=1, decision="denied", valid_for_seconds=30),
                               responder, lambda: None)
        return response

    with patch.object(gateway, "post", invalidate_after_poll):
        _, result = collector.analyze_remote_sign_in(
            observed, gateway, headers={}, review_wait_seconds=0, review_followup_seconds=1,
        )
    assert attempts == [200, 409]
    assert result.remote_review_followup_of is None
    assert audit.recent(10, lab.principal.tenant_id) == [result]


def test_grounded_provider_receives_late_denial_and_cannot_recommend_allow(
    remote_gateway, tmp_path, monkeypatch,
):
    lab, collector, gateway, _audit, reviews, responder, observed = _late_review_fixture(
        remote_gateway, tmp_path, monkeypatch,
    )
    settings = main.get_settings().model_copy(update={"openai_prompt_mode": "grounded"})
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    snapshots = []

    class LocalGroundedProvider:
        name = "openai"

        async def analyze_with_evidence(self, event, context):
            snapshots.append(context.for_event(event))
            return RuleBasedAnalyzer().assess(event).model_copy(update={
                "violation_type": ViolationType.NORMAL, "recommended_action": RecommendedAction.ALLOW,
                "risk_score": 0, "risk_level": RiskLevel.LOW, "confidence": 0.99,
            })

    monkeypatch.setattr(main, "get_analyzer", LocalGroundedProvider)
    post = gateway.post
    policy_rules = SigmaEngine(
        [rule for rule in get_sigma_engine().approved_rules
         if rule.summary.rule_id != "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"],
        [],
    )

    def after_initial_analysis(path, **kwargs):
        response = post(path, **kwargs)
        if path == "/analysis/verified-session" and not kwargs.get("params"):
            assert response.json()["verified_review_controls"]["allow_recommendation_supported"]
            reviews.record(observed.signal.session_id, RemoteSessionReview(expected_version=1, decision="denied"),
                           responder, lambda: None)
        return response

    with (
        patch.object(gateway, "post", after_initial_analysis),
        patch("app.services.zero_trust.get_sigma_engine", return_value=policy_rules),
    ):
        evaluation, result = collector.analyze_remote_sign_in(
            observed, gateway, headers={}, review_wait_seconds=0, review_followup_seconds=1,
        )
    assert evaluation.session.status == "ACTIVE"
    assert len(snapshots) == 2 and "remote_review" not in snapshots[0]
    assert snapshots[1]["remote_review"]["decision"] == "denied"
    assert result.verified_review_controls.restrictions == ["remote_review_denied"]
    assert result.verified_review_controls.action_adjusted
    assert lab.service.history(observed.signal.session_id, lab.principal) == [evaluation.session]
