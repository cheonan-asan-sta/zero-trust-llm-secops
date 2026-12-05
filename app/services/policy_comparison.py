"""Compare candidate session policy without evaluating or updating any real session."""

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime

from app.models import SecurityEvent
from app.services.sigma import get_sigma_engine
from app.services.trusted_signals import VerifiedSignal
from app.services.zero_trust import (
    evaluate_policy_signals,
    session_grant_expiry,
    session_policy_decision,
)
from app.zero_trust_models import (
    PolicyComparisonDecision,
    PolicyComparisonEntry,
    PolicyComparisonRequest,
    PolicyComparisonResult,
    PolicyResourceChange,
    ResourcePolicy,
    ZeroTrustPolicyBundle,
)


class PolicyBaselineChanged(ValueError):
    """The active policy differs from the policy selected for comparison."""


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _compare_event(
    event: SecurityEvent, resource: ResourcePolicy | None, when: datetime,
    proof: VerifiedSignal | None,
) -> PolicyComparisonDecision:
    signals = evaluate_policy_signals(event, resource, when, signed=proof is not None)
    decision = session_policy_decision(signals.deny, signals.hold, signals.step_up)
    expiry = (
        session_grant_expiry(resource, event.timestamp, when, proof)
        if decision == "ALLOW" and resource else None
    )
    return PolicyComparisonDecision(
        decision=decision,
        risk_score=signals.risk,
        reason_codes=signals.reasons or ["POLICY_SATISFIED"],
        matched_rule_ids=signals.matched,
        require_mfa=resource.require_mfa if resource else None,
        require_managed=resource.require_managed if resource else None,
        role_permitted=event.user.role in resource.roles if resource else None,
        action_permitted=event.action in resource.actions if resource else None,
        projected_grant_expires_at=expiry,
    )


def _policy_values(resource: ResourcePolicy) -> dict:
    values = resource.model_dump(exclude={"resource_id"})
    values["roles"] = set(resource.roles)
    values["actions"] = set(resource.actions)
    return values


def _resource_changes(
    current_resources: dict[str, ResourcePolicy],
    candidate_resources: dict[str, ResourcePolicy],
    request_counts: Counter[str],
) -> list[PolicyResourceChange]:
    changes = []
    for resource_id in sorted(current_resources.keys() | candidate_resources.keys()):
        old = current_resources.get(resource_id)
        new = candidate_resources.get(resource_id)
        if old is None:
            kind, fields = "added", []
        elif new is None:
            kind, fields = "removed", []
        else:
            before, after = _policy_values(old), _policy_values(new)
            fields = [key for key in before if before[key] != after[key]]
            if not fields:
                continue
            kind = "updated"
        changes.append(PolicyResourceChange(
            resource_id=resource_id,
            change=kind,
            request_count=request_counts[resource_id],
            fields=fields,
            current=old,
            candidate=new,
        ))
    return changes


def compare_policy(
    current: ZeroTrustPolicyBundle, request: PolicyComparisonRequest, *,
    verified_signals: dict[str, VerifiedSignal] | None = None,
) -> PolicyComparisonResult:
    current_sha256 = _sha256(current.model_dump_json())
    if request.expected_current_policy_sha256 not in (None, current_sha256):
        raise PolicyBaselineChanged("Active policy differs from the comparison baseline")
    candidate = request.candidate_policy
    candidate_sha256 = _sha256(candidate.model_dump_json())
    evaluated_at = request.evaluated_at.astimezone(UTC)
    current_resources = {resource.resource_id: resource for resource in current.resources}
    candidate_resources = {resource.resource_id: resource for resource in candidate.resources}
    ruleset_sha256 = get_sigma_engine().ruleset_digest_sha256
    scope = "standalone_unsigned_session" if verified_signals is None else "standalone_signed_session"
    inputs = {
        "scope": scope,
        "evaluated_at": evaluated_at.isoformat(),
        "events": [event.analysis_payload() for event in request.events],
    }
    if verified_signals is not None:
        inputs["verified_signals"] = {
            event_id: [proof.input_digest, proof.source_digest]
            for event_id, proof in verified_signals.items()
        }
    entries = []
    for event in request.events:
        resource_id = event.resource.resource_id
        current_resource = current_resources.get(resource_id)
        candidate_resource = candidate_resources.get(resource_id)
        proof = verified_signals[event.event_id] if verified_signals is not None else None
        old = _compare_event(event, current_resource, evaluated_at, proof)
        new = old if current_resource == candidate_resource else _compare_event(
            event, candidate_resource, evaluated_at, proof,
        )
        entries.append(
            PolicyComparisonEntry(
                event_id=event.event_id,
                resource_id=resource_id,
                current=old,
                candidate=new,
                decision_changed=old.decision != new.decision,
                context_changed=old != new,
            )
        )
    entries.sort(key=lambda entry: (not entry.decision_changed, not entry.context_changed))
    return PolicyComparisonResult(
        scope=scope,
        evaluated_at=evaluated_at,
        input_sha256=_sha256(
            json.dumps(inputs, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        ),
        current_policy_version=current.version,
        current_policy_sha256=current_sha256,
        candidate_policy_version=candidate.version,
        candidate_policy_sha256=candidate_sha256,
        ruleset_sha256=ruleset_sha256,
        compared=len(entries),
        decisions_changed=sum(entry.decision_changed for entry in entries),
        context_changed=sum(entry.context_changed for entry in entries),
        newly_allowed=sum(
            entry.decision_changed and entry.candidate.decision == "ALLOW" for entry in entries
        ),
        no_longer_allowed=sum(
            entry.decision_changed and entry.current.decision == "ALLOW" for entry in entries
        ),
        active_grants_require_reevaluation=current_sha256 != candidate_sha256,
        resource_changes=_resource_changes(
            current_resources, candidate_resources, Counter(entry.resource_id for entry in entries),
        ),
        drill_approvals_changed=current.fanout_drill_approvals != candidate.fanout_drill_approvals,
        entries=entries,
    )
