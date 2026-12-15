from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response

from app.behavior_context_models import ContextRevocation
from app.continuous_signal_models import SignedContinuousSignal
from app.security import Principal, Role, require_roles
from app.services.auth_alert_triage import (
    AuthAlertTriageRequest,
    AuthAlertTriageResult,
    resolve_auth_alert,
    resolve_terminal_auth_alert,
)
from app.services.behavior_context import ContextInvalid, ContextNotFound
from app.services.behavior_context_store import ContextRecordConflict, ContextStoreUnavailable
from app.services.collection_paging import CollectionPage, read_collection
from app.services.continuous_signals import ContinuousSignalService
from app.services.federated_audit import AuditQueryUnavailable
from app.services.policy_comparison import PolicyBaselineChanged, compare_policy
from app.services.remote_session_reviews import RemoteSessionReview
from app.services.settled_io import settled_io
from app.services.signal_inbox import (
    InboxConflict,
    InboxFull,
    InboxMissing,
    InboxUnavailable,
)
from app.services.trusted_signals import SignalRegistryUnavailable, SignalRejected, VerifiedSignal
from app.services.web_access_evidence import (
    CAPTURE_STATE,
    EVIDENCE_STATE,
    WebAccessCapture,
    WebAccessEvidence,
)
from app.services.zero_trust import (
    JournalUnavailable,
    SessionConflict,
    SessionMissing,
    ZeroTrustOperations,
)
from app.zero_trust_models import (
    CurrentPolicyGrantInventory,
    FanoutDrillApproval,
    PolicyComparisonRequest,
    PolicyComparisonResult,
    ProtectedAccessRequest,
    ProtectedAccessResult,
    SessionDecision,
    SessionEvaluationRequest,
    SessionEvaluationResult,
    SessionRevocationRequest,
    SignedPolicyComparisonRequest,
    SignedSessionSignal,
    ZeroTrustPolicyBundle,
)

Viewer = Annotated[Principal, Depends(require_roles(Role.VIEWER))]
Analyst = Annotated[Principal, Depends(require_roles(Role.ANALYST))]
Responder = Annotated[Principal, Depends(require_roles(Role.RESPONDER))]
ApprovalID = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]


def _require_policy_baseline(operations: ZeroTrustOperations, expected: str) -> None:
    if operations.policy_digest != expected:
        raise HTTPException(412, "Current policy differs from the comparison baseline")


def _compare(
    operations: ZeroTrustOperations, body: PolicyComparisonRequest,
    verified_signals: dict[str, VerifiedSignal] | None = None,
) -> PolicyComparisonResult:
    try:
        result = compare_policy(operations.policy, body, verified_signals=verified_signals)
        _require_policy_baseline(operations, result.current_policy_sha256)
        return result
    except PolicyBaselineChanged as error:
        raise HTTPException(412, str(error)) from error
    except OverflowError as error:
        raise HTTPException(422, "Policy comparison time outside the supported range") from error


def zero_trust_router(service: ZeroTrustOperations | None,
                      inbox_service: ContinuousSignalService | None = None,
                      *, page_service=None, page_slot=None, fanout_approvals=None,
                      remote_session_reviews=None) -> APIRouter:
    def available() -> ZeroTrustOperations:
        if service is None:
            raise HTTPException(404, "Local Zero Trust simulation is disabled in production")
        return service

    Service = Annotated[ZeroTrustOperations, Depends(available)]
    def intake_available() -> ContinuousSignalService:
        available()
        if inbox_service is None:
            raise HTTPException(404, "Continuous signal intake is not configured")
        return inbox_service

    Intake = Annotated[ContinuousSignalService, Depends(intake_available)]
    router = APIRouter(prefix="/zero-trust", tags=["Zero Trust operations simulation"])

    @router.post("/signals/inbox", status_code=202)
    def receive_signal(request: SignedContinuousSignal, principal: Analyst, intake: Intake):
        return intake.accept(request, principal)

    @router.get("/signals/inbox")
    def inbox_summary(principal: Viewer, intake: Intake):
        return intake.summary(principal)

    @router.get("/signals/inbox/{event_id}")
    def signal_receipt(event_id: str, principal: Viewer, intake: Intake):
        return intake.receipt(event_id, principal)

    @router.get("/policies", response_model=ZeroTrustPolicyBundle)
    def policies(response: Response, _: Viewer, operations: Service):
        response.headers["ETag"] = f'"p1-{operations.policy_digest}"'
        return operations.policy

    @router.get("/policies/active-grants", response_model=CurrentPolicyGrantInventory)
    async def current_policy_grants(
        request: Request, principal: Analyst, operations: Service,
        expected_policy_sha256: Annotated[str, Query(pattern=r"^[a-f0-9]{64}$")],
    ) -> CurrentPolicyGrantInventory:
        check_caller = getattr(request.state, "authentication_revalidator", None)
        if principal.auth_method not in {"api_key", "oidc"} or check_caller is None:
            raise HTTPException(401, "Authenticated analyst required for grant inventory")
        def read_inventory():
            check_caller()
            _require_policy_baseline(operations, expected_policy_sha256)
            inventory = operations.current_policy_grants(principal)
            check_caller()
            _require_policy_baseline(operations, expected_policy_sha256)
            if inventory.policy_digest_sha256 != expected_policy_sha256:
                raise HTTPException(412, "Current policy differs from the comparison baseline")
            return inventory

        async with (page_slot() if page_slot is not None else nullcontext()):
            return await settled_io(read_inventory)

    @router.post("/policies/compare", response_model=PolicyComparisonResult)
    def compare_access_policy(
        body: PolicyComparisonRequest, _: Analyst, operations: Service,
    ) -> PolicyComparisonResult:
        return _compare(operations, body)

    @router.post("/policies/compare-signed", response_model=PolicyComparisonResult)
    def compare_signed_access_policy(
        body: SignedPolicyComparisonRequest, request: Request, principal: Analyst, operations: Service,
    ) -> PolicyComparisonResult:
        check_caller = getattr(request.state, "authentication_revalidator", None)
        if principal.auth_method not in {"api_key", "oidc"} or check_caller is None:
            raise HTTPException(401, "Authenticated analyst required for signed policy comparison")
        check_caller()
        evaluated_at = datetime.now(UTC)
        verifier = operations.signal_verifier
        verified = {
            signal.event.event_id: verifier.verify(signal, principal, evaluated_at)
            for signal in body.signed_events
        }
        comparison = PolicyComparisonRequest(
            candidate_policy=body.candidate_policy,
            expected_current_policy_sha256=body.expected_current_policy_sha256,
            events=[signal.event for signal in body.signed_events],
            evaluated_at=evaluated_at,
        )
        result = _compare(operations, comparison, verified)
        returned_at = datetime.now(UTC)
        active_sources = verifier.current_source_digests(returned_at)
        if any(
            proof.expires_at <= returned_at
            or active_sources.get((principal.tenant_id, proof.source_id, proof.key_id)) != proof.source_digest
            for proof in verified.values()
        ):
            raise SignalRejected("signal source changed or expired during comparison")
        check_caller()
        _require_policy_baseline(operations, result.current_policy_sha256)
        return result

    @router.post("/sessions/evaluate", response_model=SessionEvaluationResult)
    def evaluate(request: SessionEvaluationRequest, principal: Analyst, operations: Service):
        return operations.evaluate(request, principal)

    @router.post("/signals/evaluate", response_model=SessionEvaluationResult)
    def evaluate_signed(request: SignedSessionSignal, principal: Analyst, operations: Service):
        return operations.evaluate_signed(request, principal)

    @router.post("/auth-alerts/triage", response_model=AuthAlertTriageResult)
    def triage_auth_alert(
        body: AuthAlertTriageRequest, request: Request, principal: Analyst, operations: Service,
    ):
        if principal.auth_method not in {"api_key", "oidc"}:
            raise HTTPException(401, "Authenticated analyst required for alert triage")
        check_caller = request.state.authentication_revalidator
        check_caller()
        if body.evidence is None:
            return AuthAlertTriageResult(disposition="needs_evidence")
        if isinstance(body.evidence, SignedSessionSignal):
            options = {"approval_service": fanout_approvals} if fanout_approvals is not None else {}
            disposition = resolve_auth_alert(operations, body.event, body.evidence, principal, **options)
        else:
            disposition = resolve_terminal_auth_alert(operations, body.event, body.evidence, principal)
        check_caller()
        return AuthAlertTriageResult(disposition=disposition)

    def approval_operation(method, *arguments):
        available()
        if fanout_approvals is None:
            raise HTTPException(404, "Drill approval storage is not configured")
        try:
            return getattr(fanout_approvals, method)(*arguments)
        except ContextInvalid as exc:
            raise HTTPException(422, str(exc)) from exc
        except ContextNotFound as exc:
            raise HTTPException(404, "Drill approval not found") from exc
        except ContextRecordConflict as exc:
            raise HTTPException(409, "Drill approval identifier reused") from exc
        except ContextStoreUnavailable as exc:
            raise HTTPException(503, "Drill approval storage unavailable") from exc

    @router.put("/auth-alerts/fanout-approvals/{approval_id}")
    def approve_fanout_drill(approval_id: ApprovalID, scope: FanoutDrillApproval,
                             request: Request, principal: Responder):
        return approval_operation("create", approval_id, scope, principal,
                                  request.state.authentication_revalidator)

    @router.post("/auth-alerts/fanout-approvals/{approval_id}/revoke")
    def revoke_fanout_drill(approval_id: ApprovalID, body: ContextRevocation,
                            request: Request, principal: Responder):
        return approval_operation("revoke", approval_id, body.reason, principal,
                                  request.state.authentication_revalidator)

    def remote_review_operation(method, request, *arguments):
        available()
        if remote_session_reviews is None:
            raise HTTPException(404, "Remote session review is not configured")
        check_caller = getattr(request.state, "authentication_revalidator", None)
        if check_caller is None:
            raise HTTPException(401, "Authenticated responder required")
        try:
            return getattr(remote_session_reviews, method)(*arguments, check_caller)
        except ContextInvalid as exc:
            raise HTTPException(422, str(exc)) from exc
        except ContextNotFound as exc:
            raise HTTPException(404, "Remote session review not found") from exc
        except ContextRecordConflict as exc:
            raise HTTPException(409, "A review already exists for this session version") from exc
        except ContextStoreUnavailable as exc:
            raise HTTPException(503, "Remote session review storage unavailable") from exc

    @router.put("/sessions/{session_id}/remote-review")
    def record_remote_review(session_id: ApprovalID, body: RemoteSessionReview,
                             request: Request, principal: Responder):
        return remote_review_operation("record", request, session_id, body, principal)

    @router.post("/sessions/{session_id}/remote-review/{version}/withdraw")
    def withdraw_remote_review(session_id: ApprovalID, version: Annotated[int, Path(ge=1)],
                               body: ContextRevocation, request: Request, principal: Responder):
        return remote_review_operation("withdraw", request, session_id, version, body.reason, principal)

    @router.get("/signals/status")
    def signals_status(principal: Viewer, operations: Service):
        return operations.signal_verifier.readiness(principal.tenant_id)

    @router.get("/sessions", response_model=list[SessionDecision])
    def sessions(principal: Viewer, operations: Service):
        return operations.sessions(principal)

    @router.get("/sessions/{session_id}", response_model=list[SessionDecision])
    def history(session_id: str, principal: Viewer, operations: Service):
        return operations.history(session_id, principal)

    @router.get("/session-pages", response_model=CollectionPage[SessionDecision])
    async def session_pages(
        request: Request, principal: Viewer, operations: Service,
        limit: Annotated[int, Query(ge=1, le=100)] = 12,
        cursor: Annotated[str | None, Query(min_length=1, max_length=2048, pattern=r"^[A-Za-z0-9_-]+$")] = None,
        decision: Literal["ALLOW", "STEP_UP", "HOLD", "DENY"] | None = None,
        signal_trust: Literal["demo", "verified_source"] | None = None,
    ):
        if page_service is None or page_slot is None:
            raise HTTPException(501, "Session page service is not configured")
        source_path = operations.path
        def load():
            rows = operations.sessions(principal, limit=10001)
            if len(rows) > 10000:
                raise AuditQueryUnavailable("session collection exceeds local page budget")
            return [row for row in rows if (decision is None or row.decision == decision)
                    and (signal_trust is None or row.signal_trust == signal_trust)]
        async with page_slot():
            return await read_collection(
                request, principal, page_service(), load,
                ["sessions", str(source_path)], lambda: service is operations and operations.path == source_path,
                limit=limit, cursor=cursor, filters={"decision": decision, "signal_trust": signal_trust},
            )

    @router.post("/sessions/{session_id}/revoke", response_model=SessionDecision)
    def revoke(session_id: str, request: SessionRevocationRequest,
               principal: Responder, operations: Service):
        return operations.revoke(session_id, request, principal)

    @router.post("/protected-access", response_model=ProtectedAccessResult)
    def protected_access(request: ProtectedAccessRequest, principal: Analyst,
                         operations: Service, response: Response, http_request: Request):
        capture = getattr(http_request.state, CAPTURE_STATE, None)
        authority = getattr(http_request.app.state, "oidc_live_authority", None)
        correlation = None
        if isinstance(capture, WebAccessCapture) and callable(authority):
            policy_sha = operations.policy_digest
            correlation = capture.correlate(principal, request, policy_sha, getattr(authority, "issuer", ""))
        if correlation is None:
            result = operations.access(request, principal)
        else:
            http_request.state.authentication_revalidator()
            result = operations.access(request, principal, execution_request_sha256=correlation[0])
            journal_verified = not result.allowed
            if result.allowed and result.session_version is not None:
                try:
                    operations.analysis_execution_access(
                        request.session_id, principal, correlation[0],
                        expected_version=result.session_version,
                    )
                    journal_verified = True
                except (SessionConflict, SessionMissing, JournalUnavailable, OSError):
                    pass
            if journal_verified and operations.policy_digest == policy_sha:
                setattr(http_request.state, EVIDENCE_STATE, WebAccessEvidence.from_result(
                    capture, correlation, policy_sha, request, result,
                ))
        if not result.allowed:
            response.status_code = 403
        return result

    return router


def install_zero_trust_error_handlers(app):
    from fastapi.responses import JSONResponse

    @app.exception_handler(InboxConflict)
    async def conflicting_delivery(_request, _exc):
        return JSONResponse({"detail": "Signal event identifier already has different input"},
                            status_code=409)

    @app.exception_handler(InboxFull)
    async def full_inbox(_request, _exc):
        return JSONResponse({"detail": "Signal inbox capacity reached; delivery not accepted"},
                            status_code=429, headers={"Retry-After": "1"})

    @app.exception_handler(InboxMissing)
    async def missing_delivery(_request, _exc):
        return JSONResponse({"detail": "Signal receipt not found"}, status_code=404)

    @app.exception_handler(InboxUnavailable)
    async def unavailable_inbox(_request, _exc):
        return JSONResponse({"detail": "Signal inbox unavailable; delivery not acknowledged"},
                            status_code=503)

    @app.exception_handler(SignalRejected)
    async def rejected_signal(_request, _exc):
        return JSONResponse({"detail": "Signal source, signature, scope or freshness rejected"},
                            status_code=401)

    @app.exception_handler(SignalRegistryUnavailable)
    async def unavailable_sources(_request, _exc):
        return JSONResponse({"detail": "Trusted signal registry unavailable; access denied"},
                            status_code=503)

    @app.exception_handler(SessionConflict)
    async def conflict(_request, _exc):
        return JSONResponse({"detail": "Session version, identity, order or event conflict"},
                            status_code=409)

    @app.exception_handler(SessionMissing)
    async def missing(_request, _exc):
        return JSONResponse({"detail": "Session not found"}, status_code=404)

    @app.exception_handler(JournalUnavailable)
    async def unavailable(_request, _exc):
        return JSONResponse({"detail": "Zero Trust journal unavailable; access denied"},
                            status_code=503)
