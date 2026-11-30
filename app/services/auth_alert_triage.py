"""Resolve a shadow authentication alert using current, server-verified session evidence."""

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import Field

from app.models import SecurityEvent, StrictModel
from app.security import Principal, Role
from app.services.behavior_context_store import ContextStoreUnavailable
from app.services.policy_journal import JournalUnavailable
from app.services.session_analysis_evidence import (
    collect_session_evidence,
    required_mfa_challenge_unsatisfied,
)
from app.services.trusted_signals import SignalRegistryUnavailable, SignalRejected
from app.services.zero_trust import SessionConflict, SessionMissing, ZeroTrustOperations
from app.zero_trust_models import SignedAuthAttemptReceipt, SignedSessionSignal

AlertDisposition = Literal["confirmed", "cleared", "needs_evidence"]


class AuthAlertTriageRequest(StrictModel):
    event: SecurityEvent
    evidence: Annotated[
        SignedSessionSignal | SignedAuthAttemptReceipt, Field(discriminator="schema_version")
    ] | None = None


class AuthAlertTriageResult(StrictModel):
    disposition: AlertDisposition


POLICY_RESTRICTIONS = frozenset(
    {
        "FRESH_MFA_REQUIRED",
        "MANAGED_DEVICE_REQUIRED",
        "RESOURCE_NOT_REGISTERED",
        "RESOURCE_SCOPE_DENIED",
        "SESSION_ALREADY_REVOKED",
        "DEVICE_COMPROMISED",
        "IDENTITY_DENIED",
    }
)


def resolve_auth_alert(
    service: ZeroTrustOperations,
    event: SecurityEvent,
    signal: SignedSessionSignal,
    principal: Principal,
    *, approval_service=None,
) -> AlertDisposition:
    """Read and recheck. A disposition has no effect on grants or policy decisions."""
    try:
        context = collect_session_evidence(service, signal, principal)
        facts = context.for_event(event)
        session = facts["session"]
        if session["decision"] in {"DENY", "STEP_UP"} and (
            not POLICY_RESTRICTIONS.isdisjoint(session["reason_codes"])
            or required_mfa_challenge_unsatisfied(facts["policy"], session)
        ):
            return "confirmed"
        if (
            event.action == "REMOTE_ACCESS"
            and (
                (session["decision"] == "STEP_UP" and session["only_generic_remote_logon_rule_matched"])
                or (session["decision"] == "DENY" and "HIGH_RISK" in session["reason_codes"])
            )
            and _confirm_fanout(service, signal.session_id, session, principal, approval_service)
        ):
            context.for_event(event)
            return "confirmed"
    except (
        SignalRejected,
        SignalRegistryUnavailable,
        JournalUnavailable,
        SessionConflict,
        SessionMissing,
        OSError,
    ):
        return "needs_evidence"

    if session["approval_currently_usable"]:
        return "cleared"
    return "needs_evidence"


def _confirm_fanout(service, session_id, snapshot, principal, approval_service):
    def check(approvals=()):
        return service.has_recent_verified_scope_denial_fanout(
            session_id, principal, input_digest=snapshot["input_digest_sha256"],
            version=snapshot["version"], now=datetime.now(UTC), operator_approvals=approvals,
        )

    if approval_service is not None:
        try:
            with approval_service.active(principal.tenant_id, service.policy_digest, datetime.now(UTC)) as records:
                return check(records)
        except ContextStoreUnavailable:
            # Unavailable operator records cannot suppress an otherwise confirmed alert.
            pass
    return check()


def resolve_terminal_auth_alert(
    service: ZeroTrustOperations,
    event: SecurityEvent,
    receipt: SignedAuthAttemptReceipt,
    principal: Principal,
    *,
    now: datetime | None = None,
) -> AlertDisposition:
    """Clear only a shadow alert for an authenticated gateway's exact pre-auth terminal event."""
    checked_at = now or datetime.now(UTC)
    caller_expiry = principal.authentication_expires_at
    if (
        principal.auth_method not in {"api_key", "oidc"}
        or Role.ANALYST not in principal.effective_roles
        or (principal.auth_method == "oidc" and caller_expiry is None)
        or (
            caller_expiry is not None
            and (caller_expiry.utcoffset() is None or caller_expiry <= checked_at)
        )
        or not event.user.active
        or event.device.security_posture == "compromised"
        or event.auth_context.authentication_result != "unknown"
        or event.auth_context.mfa not in {"unknown", "not_required"}
        or event.auth_context.failed_attempts != 0
    ):
        return "needs_evidence"
    try:
        receipt = SignedAuthAttemptReceipt.model_validate(receipt.model_dump(mode="json"))
        source_digest = service.signal_verifier.verify_auth_attempt(
            receipt, event, principal, checked_at
        )
        if service.has_session_event(event.event_id, principal):
            return "needs_evidence"
        checked_at = now or datetime.now(UTC)
        if (
            checked_at >= receipt.expires_at
            or (caller_expiry is not None and caller_expiry <= checked_at)
            or source_digest
            != service.signal_verifier.source_digest(
                principal.tenant_id, receipt.source_id, receipt.key_id, checked_at
            )
        ):
            return "needs_evidence"
    except (ValueError, SignalRegistryUnavailable, JournalUnavailable, OSError):
        return "needs_evidence"
    return "cleared"
