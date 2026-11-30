"""Persist operator-approved fanout drill scope independently of access policy."""

from contextlib import contextmanager
from datetime import UTC, datetime

from pydantic import ValidationError

from app.security import Role
from app.services.behavior_context import ContextInvalid, ContextNotFound, digest
from app.services.behavior_context_store import ContextStoreUnavailable
from app.services.trusted_signals import SignalRejected
from app.zero_trust_models import FanoutDrillApproval

APPROVAL_KIND = "fanout_drill_approval"


def _require_responder(principal):
    if (
        principal.auth_method not in {"api_key", "oidc"}
        or Role.RESPONDER not in principal.effective_roles
    ):
        raise SignalRejected("authenticated responder required for drill approvals")


class FanoutApprovalService:
    def __init__(self, store, operations, *, clock=None):
        self.store = store
        self.operations = operations
        self.clock = clock or (lambda: datetime.now(UTC))

    def create(self, approval_id, scope, principal, check_caller):
        _require_responder(principal)
        if scope.tenant_id != principal.tenant_id:
            raise SignalRejected("drill approval tenant mismatch")
        resources = self.operations.resources
        remote = resources.get(scope.remote_resource_id)
        if (
            remote is None
            or "REMOTE_ACCESS" not in remote.actions
            or any(
                target not in resources or "READ" not in resources[target].actions
                for target in scope.read_resource_ids
            )
        ):
            raise ContextInvalid(
                "drill approval must reference registered read and remote resources"
            )
        payload = {
            "scope": scope.model_dump(mode="json"),
            "policy_digest_sha256": self.operations.policy_digest,
        }
        with self.store.transaction() as tx:
            check_caller()
            now = self.clock()
            previous = tx.get(APPROVAL_KIND, principal.tenant_id, approval_id)
            if previous is None and scope.valid_from < now:
                raise ContextInvalid("drill approval cannot be backdated")
            saved = tx.put(
                APPROVAL_KIND,
                principal.tenant_id,
                approval_id,
                payload,
                actor=principal.subject,
                now=now,
            )
            revoked = tx.revoked(APPROVAL_KIND, principal.tenant_id, approval_id)
        return {
            "approval_id": approval_id,
            "approved_by": saved["entry"]["actor"],
            "duplicate": saved["duplicate"],
            "revoked": revoked,
        }

    def revoke(self, approval_id, reason, principal, check_caller):
        _require_responder(principal)
        with self.store.transaction() as tx:
            check_caller()
            if tx.get(APPROVAL_KIND, principal.tenant_id, approval_id) is None:
                raise ContextNotFound("drill approval not found")
            result = tx.put(
                "revocation",
                principal.tenant_id,
                digest([APPROVAL_KIND, approval_id]),
                {"target_kind": APPROVAL_KIND, "target_id": approval_id, "reason": reason},
                actor=principal.subject,
                now=self.clock(),
            )
        return {"approval_id": approval_id, "revoked": True, "duplicate": result["duplicate"]}

    @contextmanager
    def active(self, tenant_id, policy_digest, now):
        # Keep approval creation and withdrawal serialized through the alert decision.
        with self.store.transaction() as tx:
            entries = [row for row in tx.entries if row["tenant_id"] == tenant_id]
            revoked = {
                row["payload"]["target_id"]
                for row in entries
                if row["kind"] == "revocation" and row["payload"]["target_kind"] == APPROVAL_KIND
            }
            try:
                records = [
                    FanoutDrillApproval.model_validate(row["payload"]["scope"])
                    for row in entries
                    if row["kind"] == APPROVAL_KIND
                    and row["record_id"] not in revoked
                    and row["payload"].get("policy_digest_sha256") == policy_digest
                    and datetime.fromisoformat(row["created_at"]) <= now
                ]
            except (KeyError, ValidationError) as exc:
                raise ContextStoreUnavailable("drill approval record unavailable") from exc
            yield tuple(scope for scope in records if scope.valid_from <= now < scope.valid_until)
