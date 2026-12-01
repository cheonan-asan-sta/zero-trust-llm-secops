"""Compare candidate session policy without evaluating or updating any real session."""

import hashlib
import json
from datetime import UTC, datetime

from app.models import SecurityEvent
from app.services.sigma import get_sigma_engine
from app.services.zero_trust import evaluate_policy_signals, session_policy_decision
from app.zero_trust_models import (
    PolicyComparisonDecision,
    PolicyComparisonEntry,
    PolicyComparisonRequest,
    PolicyComparisonResult,
    ResourcePolicy,
    ZeroTrustPolicyBundle,
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _compare_event(
    event: SecurityEvent, resource: ResourcePolicy | None, when: datetime,
) -> PolicyComparisonDecision:
    signals = evaluate_policy_signals(event, resource, when)
    return PolicyComparisonDecision(
        decision=session_policy_decision(signals.deny, signals.hold, signals.step_up),
        risk_score=signals.risk,
        reason_codes=signals.reasons or ["POLICY_SATISFIED"],
        require_mfa=resource.require_mfa if resource else None,
        require_managed=resource.require_managed if resource else None,
        role_permitted=event.user.role in resource.roles if resource else None,
        action_permitted=event.action in resource.actions if resource else None,
    )


def compare_policy(
    current: ZeroTrustPolicyBundle, request: PolicyComparisonRequest
) -> PolicyComparisonResult:
    candidate = request.candidate_policy
    evaluated_at = request.evaluated_at.astimezone(UTC)
    current_resources = {resource.resource_id: resource for resource in current.resources}
    candidate_resources = {resource.resource_id: resource for resource in candidate.resources}
    ruleset_sha256 = get_sigma_engine().ruleset_digest_sha256
    inputs = {
        "scope": "standalone_unsigned_session",
        "evaluated_at": evaluated_at.isoformat(),
        "events": [event.analysis_payload() for event in request.events],
    }
    entries = []
    for event in request.events:
        resource_id = event.resource.resource_id
        old = _compare_event(event, current_resources.get(resource_id), evaluated_at)
        new = _compare_event(event, candidate_resources.get(resource_id), evaluated_at)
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
        evaluated_at=evaluated_at,
        input_sha256=_sha256(
            json.dumps(inputs, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        ),
        current_policy_version=current.version,
        current_policy_sha256=_sha256(current.model_dump_json()),
        candidate_policy_version=candidate.version,
        candidate_policy_sha256=_sha256(candidate.model_dump_json()),
        ruleset_sha256=ruleset_sha256,
        compared=len(entries),
        decisions_changed=sum(entry.decision_changed for entry in entries),
        context_changed=sum(entry.context_changed for entry in entries),
        entries=entries,
    )
