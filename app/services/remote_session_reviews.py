"""Authenticated server review of one exact remote session observation."""

import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import Field

from app.models import StrictModel
from app.security import Role
from app.services.behavior_context import ContextInvalid, ContextNotFound, digest
from app.services.trusted_signals import SignalRejected
from app.zero_trust_models import MAX_EVALUATION_VERSION

REVIEW_KIND = "remote_session_review"
REMOTE_REVIEW_NOT_CURRENT = "Current remote review is unavailable for follow-up"
RemoteReviewStatus = Literal["ready", "missing", "expired", "withdrawn", "unavailable"]


class RemoteSessionReview(StrictModel):
    expected_version: int = Field(ge=1, le=MAX_EVALUATION_VERSION)
    decision: Literal["approved", "denied"]
    valid_for_seconds: int | None = Field(default=None, ge=1, le=120)


class RemoteReviewAvailability(StrictModel):
    status: RemoteReviewStatus


@dataclass(frozen=True)
class RemoteReviewFollowup:
    analysis_id: str
    initial_analysis_id: str


def followup_analysis_id(signal, principal, facts):
    session = facts["session"]
    return digest([
        "remote_review_followup_v1", principal.tenant_id, principal.subject, signal.session_id,
        session["version"], session["input_digest_sha256"],
    ])


def matches_followup_observation(record, signal, principal, facts):
    if record is None or (
        record.event_id != signal.event.event_id
        or record.tenant_id != principal.tenant_id
        or record.actor_id != principal.subject
    ):
        return False
    saved = record.verification_context or {}
    session = saved.get("session") or {}
    return (
        saved.get("scope") == facts["scope"]
        and saved.get("tenant_id") == principal.tenant_id
        and saved.get("not_an_access_grant") is True
        and "execution" not in saved
        and "native_execution" not in saved
        and saved.get("policy") == facts["policy"]
        and saved.get("signal") == facts["signal"]
        and session.get("version") == facts["session"]["version"]
        and session.get("input_digest_sha256") == facts["session"]["input_digest_sha256"]
    )


def verified_remote_review_denied(facts):
    review = facts.get("remote_review")
    return (
        isinstance(review, dict)
        and review.get("decision") == "denied"
        and review.get("source") == "authenticated_server_responder"
        and review.get("exact_session_observation") is True
    )


def _record_id(session_id, version):
    return digest([REVIEW_KIND, session_id, version])


def _require_responder(principal):
    if (
        principal.auth_method not in {"api_key", "oidc"}
        or Role.RESPONDER not in principal.effective_roles
    ):
        raise SignalRejected("authenticated responder required for remote session review")


class RemoteSessionReviewService:
    def __init__(self, store, operations):
        self.store = store
        self.operations = operations

    def record(self, session_id, review, principal, check_caller):
        _require_responder(principal)
        record_id = _record_id(session_id, review.expected_version)
        with self.store.transaction() as transaction:
            check_caller()
            history, _ = self.operations.analysis_history(session_id, principal)
            current = history[-1]
            now = datetime.now(UTC)
            if (
                current.version != review.expected_version
                or current.action != "REMOTE_ACCESS"
                or current.signal_trust != "verified_source"
                or current.policy_digest_sha256 != self.operations.policy_digest
                or current.signal_expires_at is None
                or current.signal_expires_at <= now
                or principal.subject in {current.operator_id, current.user_id}
            ):
                raise ContextInvalid("review requires an independent responder and a current signed remote session")
            previous = transaction.get(REVIEW_KIND, principal.tenant_id, record_id)
            created_at = datetime.fromisoformat(previous["created_at"]) if previous else now
            expires = current.signal_expires_at
            if review.valid_for_seconds is not None:
                expires = min(expires, created_at + timedelta(seconds=review.valid_for_seconds))
            payload = {
                "decision": review.decision,
                "input_digest_sha256": current.input_digest_sha256,
                "policy_digest_sha256": current.policy_digest_sha256,
                "valid_until": expires.isoformat(),
            }
            if review.valid_for_seconds is not None:
                payload["valid_for_seconds"] = review.valid_for_seconds
            saved = transaction.put(
                REVIEW_KIND, principal.tenant_id, record_id, payload, actor=principal.subject, now=now
            )
            withdrawn = transaction.revoked(REVIEW_KIND, principal.tenant_id, record_id)
        return {"decision": review.decision, "duplicate": saved["duplicate"], "withdrawn": withdrawn}

    def withdraw(self, session_id, version, reason, principal, check_caller):
        _require_responder(principal)
        record_id = _record_id(session_id, version)
        with self.store.transaction() as transaction:
            check_caller()
            if transaction.get(REVIEW_KIND, principal.tenant_id, record_id) is None:
                raise ContextNotFound("remote session review not found")
            result = transaction.put(
                "revocation", principal.tenant_id, digest([REVIEW_KIND, record_id]),
                {"target_kind": REVIEW_KIND, "target_id": record_id, "reason": reason},
                actor=principal.subject, now=datetime.now(UTC),
            )
        return {"withdrawn": True, "duplicate": result["duplicate"]}

    def _current_review(self, context, signal, principal):
        if signal.event.action != "REMOTE_ACCESS":
            return "missing", None
        now = datetime.now(UTC)
        facts = context.for_event(signal.event, now=now)
        session = facts["session"]
        record_id = _record_id(signal.session_id, session["version"])
        with self.store.transaction() as transaction:
            record = transaction.get(REVIEW_KIND, principal.tenant_id, record_id)
            if record is None:
                return "missing", None
            if transaction.revoked(REVIEW_KIND, principal.tenant_id, record_id):
                return "withdrawn", None
        payload = record["payload"]
        until = datetime.fromisoformat(payload["valid_until"])
        if (
            payload["input_digest_sha256"] != session["input_digest_sha256"]
            or payload["policy_digest_sha256"] != facts["policy"]["digest_sha256"]
            or now < datetime.fromisoformat(record["created_at"])
        ):
            return "missing", None
        if now >= until:
            return "expired", None
        return "ready", payload

    def status(self, context, signal, principal) -> RemoteReviewStatus:
        status, _ = self._current_review(context, signal, principal)
        return status

    def attach(self, context, signal, principal):
        _, payload = self._current_review(context, signal, principal)
        if payload is None:
            return context
        facts = context.for_event(signal.event)
        until = datetime.fromisoformat(payload["valid_until"])
        expires = min(until, context.expires_at)
        facts["valid_until"] = expires.isoformat()
        facts["remote_review"] = {
            "decision": payload["decision"], "source": "authenticated_server_responder",
            "exact_session_observation": True, "valid_until": expires.isoformat(),
        }
        return replace(
            context, expires_at=expires,
            facts_json=json.dumps(facts, sort_keys=True, ensure_ascii=False).encode(),
        )
