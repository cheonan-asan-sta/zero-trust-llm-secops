import re
from datetime import datetime, timedelta
from typing import Literal

from pydantic import Field, field_validator, model_serializer, model_validator

from app.behavior_context_models import BehaviorScope
from app.continuous_signal_models import MAX_SECURITY_VERSION, ObservationKind, ResourceIdentifier
from app.models import AnalysisResult, EventAction, SecurityEvent, StrictModel
from app.wordpress_login_models import WORDPRESS_LOGIN_RESOURCE, WordPressLoginEvidence

MAX_EVALUATION_VERSION = 200
LOGIN_EVIDENCE_EXPIRED = "verified_login_evidence_expired"


class ResourcePolicy(StrictModel):
    resource_id: str
    resource_type: str
    sensitivity: Literal["internal", "high", "critical"]
    roles: list[str] = Field(min_length=1)
    actions: list[EventAction] = Field(min_length=1)
    require_mfa: bool = True
    require_managed: bool = True
    max_signal_age_seconds: int = Field(default=300, ge=30, le=3600)
    grant_ttl_seconds: int = Field(default=60, ge=1, le=300)


class FanoutDrillApproval(StrictModel):
    """Server-owned approval for expected policy denials in one read-only drill."""

    tenant_id: str = Field(min_length=1, max_length=64)
    operator_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=64)
    device_id: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=64)
    remote_resource_id: ResourceIdentifier
    read_resource_ids: list[ResourceIdentifier] = Field(min_length=8, max_length=64)
    valid_from: datetime
    valid_until: datetime

    @model_validator(mode="after")
    def validate_scope(self):
        if self.valid_from.utcoffset() is None or self.valid_until.utcoffset() is None:
            raise ValueError("drill window requires timezone-aware timestamps")
        if not timedelta(0) < self.valid_until - self.valid_from <= timedelta(minutes=30):
            raise ValueError("drill window must be positive and at most 30 minutes")
        if len(set(self.read_resource_ids)) != len(self.read_resource_ids):
            raise ValueError("drill read resource identifiers must be distinct")
        return self


class ZeroTrustPolicyBundle(StrictModel):
    version: str
    resources: list[ResourcePolicy] = Field(min_length=1)
    fanout_drill_approvals: list[FanoutDrillApproval] = Field(default_factory=list, max_length=32)

    @model_serializer(mode="wrap")
    def serialize_compatible_policy(self, handler):
        result = handler(self)
        if not self.fanout_drill_approvals:
            result.pop("fanout_drill_approvals", None)
        return result


class SessionEvaluationRequest(StrictModel):
    session_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    expected_version: int = Field(ge=0, le=MAX_EVALUATION_VERSION)
    event: SecurityEvent


class PolicyComparisonParameters(StrictModel):
    candidate_policy: ZeroTrustPolicyBundle
    expected_current_policy_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @field_validator("candidate_policy")
    @classmethod
    def validate_candidate_resources(cls, candidate):
        resources = candidate.resources
        if len(resources) > 128 or len({entry.resource_id for entry in resources}) != len(resources):
            raise ValueError("candidate resources must be unique and at most 128")
        return candidate


class PolicyComparisonRequest(PolicyComparisonParameters):
    events: list[SecurityEvent] = Field(min_length=1, max_length=32)
    evaluated_at: datetime

    @model_validator(mode="after")
    def validate_comparison_inputs(self):
        if self.evaluated_at.utcoffset() is None:
            raise ValueError("policy comparison requires a timezone-aware evaluation time")
        if len({entry.event_id for entry in self.events}) != len(self.events):
            raise ValueError("comparison event identifiers must be unique")
        return self


class PolicyComparisonDecision(StrictModel):
    decision: Literal["ALLOW", "STEP_UP", "HOLD", "DENY"]
    risk_score: int
    reason_codes: list[str]
    matched_rule_ids: list[str]
    require_mfa: bool | None
    require_managed: bool | None
    role_permitted: bool | None
    action_permitted: bool | None
    projected_grant_expires_at: datetime | None = None


class PolicyComparisonEntry(StrictModel):
    event_id: str
    resource_id: str
    current: PolicyComparisonDecision
    candidate: PolicyComparisonDecision
    decision_changed: bool
    context_changed: bool


class PolicyResourceChange(StrictModel):
    resource_id: str
    change: Literal["added", "removed", "updated"]
    request_count: int
    fields: list[str]
    current: ResourcePolicy | None
    candidate: ResourcePolicy | None
    relaxed_controls: list[Literal[
        "ROLE_SCOPE_EXPANDED",
        "ACTION_SCOPE_EXPANDED",
        "MFA_REQUIREMENT_REMOVED",
        "MANAGED_DEVICE_REQUIREMENT_REMOVED",
        "SIGNAL_AGE_EXTENDED",
        "GRANT_TTL_EXTENDED",
        "RESOURCE_SENSITIVITY_LOWERED",
    ]] = Field(default_factory=list)

    @model_validator(mode="after")
    def derive_relaxed_controls(self):
        # Earlier saved reports contain the same policy pair without the derived field.
        old, new = self.current, self.candidate
        if "relaxed_controls" in self.model_fields_set or old is None or new is None:
            return self
        sensitivity = ("internal", "high", "critical")
        relaxations = (
            ("ROLE_SCOPE_EXPANDED", bool(set(new.roles) - set(old.roles))),
            ("ACTION_SCOPE_EXPANDED", bool(set(new.actions) - set(old.actions))),
            ("MFA_REQUIREMENT_REMOVED", old.require_mfa and not new.require_mfa),
            ("MANAGED_DEVICE_REQUIREMENT_REMOVED", old.require_managed and not new.require_managed),
            ("SIGNAL_AGE_EXTENDED", new.max_signal_age_seconds > old.max_signal_age_seconds),
            ("GRANT_TTL_EXTENDED", new.grant_ttl_seconds > old.grant_ttl_seconds),
            ("RESOURCE_SENSITIVITY_LOWERED", sensitivity.index(new.sensitivity) < sensitivity.index(old.sensitivity)),
        )
        self.relaxed_controls = [control for control, relaxed in relaxations if relaxed]
        return self


class PolicyComparisonResult(StrictModel):
    scope: Literal["standalone_unsigned_session", "standalone_signed_session"]
    evaluated_at: datetime
    input_sha256: str
    current_policy_version: str
    current_policy_sha256: str
    candidate_policy_version: str
    candidate_policy_sha256: str
    ruleset_sha256: str
    compared: int
    decisions_changed: int
    context_changed: int
    newly_allowed: int
    no_longer_allowed: int
    active_grants_require_reevaluation: bool
    resource_changes: list[PolicyResourceChange]
    drill_approvals_changed: bool
    entries: list[PolicyComparisonEntry]


class CurrentPolicyGrantInventory(StrictModel):
    policy_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    measured_at: datetime
    verified_grants: int = Field(ge=0)
    demo_grants: int = Field(ge=0)
    earliest_expires_at: datetime | None = None


class SessionDecision(StrictModel):
    session_id: str
    tenant_id: str
    operator_id: str
    user_id: str
    device_id: str
    version: int = Field(ge=1, le=MAX_SECURITY_VERSION)
    event_id: str
    observed_at: datetime
    evaluated_at: datetime
    source_ip: str
    resource_id: str
    action: EventAction
    decision: Literal["ALLOW", "STEP_UP", "HOLD", "DENY"]
    status: Literal["ACTIVE", "STEP_UP_REQUIRED", "HELD", "REVOKED"]
    risk_score: int = Field(ge=0, le=100)
    reason_codes: list[str]
    evidence: list[str]
    matched_rule_ids: list[str]
    policy_version: str
    policy_digest_sha256: str
    input_digest_sha256: str
    grant_expires_at: datetime | None = None
    signal_trust: Literal["demo", "verified_source"] = "demo"
    signal_source_id: str | None = None
    signal_key_id: str | None = None
    signal_source_digest: str | None = None
    signal_expires_at: datetime | None = None
    challenge_id: str | None = None
    challenge_expires_at: datetime | None = None
    enforcement_mode: Literal["local_simulation"] = "local_simulation"

    @model_validator(mode="after")
    def security_versions_never_authorize(self):
        if self.version <= MAX_EVALUATION_VERSION:
            return self  # Preserve existing legacy decisions and synthetic fixtures.
        ranks = {"STEP_UP": 1, "HOLD": 2, "DENY": 3}
        states = {"STEP_UP": "STEP_UP_REQUIRED", "HOLD": "HELD", "DENY": "REVOKED"}
        if (self.decision not in ranks or self.status != states[self.decision]
                or self.grant_expires_at is not None):
            raise ValueError("security-only versions cannot authorize access")
        if ((self.version == 202 and ranks[self.decision] < 2)
                or (self.version == 203 and self.decision == "STEP_UP")
                or (self.version == 203 and self.decision == "HOLD"
                    and "SIGNAL_PROOF_EXPIRED" not in self.reason_codes)
                or (self.version == MAX_SECURITY_VERSION and self.decision != "DENY")):
            raise ValueError("security-only revision budget does not permit this state")
        return self


class SessionEvaluationResult(StrictModel):
    session: SessionDecision
    grant_token: str | None = None
    duplicate: bool = False


class SessionRevocationRequest(StrictModel):
    expected_version: int = Field(ge=1, le=MAX_SECURITY_VERSION)
    note: str = Field(min_length=3, max_length=300, pattern=r"\S.*")


class ProtectedAccessRequest(StrictModel):
    session_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    resource_id: str = Field(min_length=1, max_length=128)
    action: EventAction
    grant_token: str = Field(min_length=32, max_length=128, repr=False)


class ProtectedAccessResult(StrictModel):
    allowed: bool
    reason_code: str
    session_version: int | None = None
    content: str | None = None
    enforcement_mode: Literal["local_simulation"] = "local_simulation"


class SignalKey(StrictModel):
    key_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    public_key_pem: str = Field(min_length=50, max_length=1000)
    enabled: bool = True
    not_before: datetime
    not_after: datetime

    @field_validator("not_before", "not_after")
    @classmethod
    def aware_time(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("key validity requires timezone")
        return value

    @model_validator(mode="after")
    def valid_window(self):
        if self.not_after <= self.not_before:
            raise ValueError("invalid key validity window")
        return self


class TrustedSignalSource(StrictModel):
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    enabled: bool = True
    user_ids: list[str] = Field(min_length=1, max_length=100)
    device_ids: list[str] = Field(min_length=1, max_length=100)
    roles: list[str] = Field(min_length=1, max_length=20)
    # Empty preserves legacy full-session-only authority. Nonempty sources are
    # observation-only and cannot use the old full-session proof endpoint.
    observation_kinds: list[ObservationKind] = Field(default_factory=list, max_length=2)
    keys: list[SignalKey] = Field(min_length=1, max_length=10)
    guardduty_resource_ids: list[ResourceIdentifier] = Field(default_factory=list, max_length=100)
    session_proof_resource_ids: list[ResourceIdentifier] = Field(default_factory=list, max_length=100)
    behavior_scopes: list[BehaviorScope] = Field(default_factory=list, max_length=100)
    execution_scopes: list[BehaviorScope] = Field(default_factory=list, max_length=100)
    auth_attempt_resource_ids: list[ResourceIdentifier] = Field(default_factory=list, max_length=100)
    login_evidence_resource_ids: list[ResourceIdentifier] = Field(default_factory=list, max_length=100)

    @model_serializer(mode="wrap")
    def serialize_source(self, handler):
        value = handler(self)
        # Existing session proofs bind the serialized source record.
        if not self.guardduty_resource_ids:
            value.pop("guardduty_resource_ids", None)
        if not self.session_proof_resource_ids:
            value.pop("session_proof_resource_ids", None)
        if not self.behavior_scopes:
            value.pop("behavior_scopes", None)
        if not self.execution_scopes:
            value.pop("execution_scopes", None)
        if not self.auth_attempt_resource_ids:
            value.pop("auth_attempt_resource_ids", None)
        if not self.login_evidence_resource_ids:
            value.pop("login_evidence_resource_ids", None)
        return value

    @model_validator(mode="after")
    def auth_attempt_scope(self):
        if self.auth_attempt_resource_ids and (
            self.observation_kinds
            or self.behavior_scopes
            or self.execution_scopes
            or self.guardduty_resource_ids
            or self.session_proof_resource_ids
        ):
            raise ValueError("Authentication attempt receipts require a dedicated source")
        return self

    @model_validator(mode="after")
    def login_evidence_scope(self):
        if self.login_evidence_resource_ids and (
            self.observation_kinds or self.behavior_scopes or self.execution_scopes
            or self.guardduty_resource_ids or self.session_proof_resource_ids
            or self.auth_attempt_resource_ids
        ):
            raise ValueError("Verified login evidence requires a dedicated source")
        return self

    @model_validator(mode="after")
    def behavior_scope(self):
        if self.behavior_scopes:
            if (self.observation_kinds or self.guardduty_resource_ids
                    or self.session_proof_resource_ids or self.execution_scopes):
                raise ValueError("Behavior captures require a dedicated source")
            scopes = [scope.model_dump_json() for scope in self.behavior_scopes]
            if len(set(scopes)) != len(scopes):
                raise ValueError("Behavior scopes must be distinct")
            if any(scope.user_id not in self.user_ids or scope.device_id not in self.device_ids
                   for scope in self.behavior_scopes):
                raise ValueError("Behavior scope exceeds registered subjects")
        return self

    @model_validator(mode="after")
    def execution_scope(self):
        if self.execution_scopes:
            if (self.behavior_scopes or self.observation_kinds or self.guardduty_resource_ids
                    or self.session_proof_resource_ids):
                raise ValueError("Execution evidence requires a dedicated source")
            scopes = [scope.model_dump_json() for scope in self.execution_scopes]
            if len(set(scopes)) != len(scopes):
                raise ValueError("Execution scopes must be distinct")
            if any(scope.user_id not in self.user_ids or scope.device_id not in self.device_ids
                   for scope in self.execution_scopes):
                raise ValueError("Execution scope exceeds registered subjects")
        return self

    @model_validator(mode="after")
    def guardduty_scope(self):
        if ("guardduty" in self.observation_kinds or self.guardduty_resource_ids) and (
            self.observation_kinds != ["guardduty"] or not self.guardduty_resource_ids
        ):
            raise ValueError("GuardDuty requires a dedicated source and resource scope")
        return self

    @model_validator(mode="after")
    def session_proof_scope(self):
        if ("session_proof" in self.observation_kinds or self.session_proof_resource_ids) and (
            self.observation_kinds != ["session_proof"] or not self.session_proof_resource_ids
        ):
            raise ValueError("Session proof observations require a dedicated source and resource scope")
        return self


class TrustedSignalRegistry(StrictModel):
    sources: list[TrustedSignalSource] = Field(max_length=100)


class SignedAuthAttemptReceipt(StrictModel):
    """A trusted gateway observed a permanent stop before credential verification or grant."""

    schema_version: Literal["zt-auth-attempt-1"] = "zt-auth-attempt-1"
    algorithm: Literal["Ed25519"] = "Ed25519"
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    event_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    outcome: Literal["client_cancelled", "upstream_unavailable"]
    terminal_state: Literal["closed_before_authentication"] = "closed_before_authentication"
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$", repr=False)

    @field_validator("issued_at", "expires_at")
    @classmethod
    def receipt_time_requires_timezone(cls, value):
        if value.utcoffset() is None:
            raise ValueError("receipt timestamps require timezone")
        return value

    @model_validator(mode="after")
    def bounded_lifetime(self):
        if not 0 < (self.expires_at - self.issued_at).total_seconds() <= 60:
            raise ValueError("authentication attempt receipt lifetime must be at most 60 seconds")
        return self


class SignedLoginEvidence(StrictModel):
    """A registered collector's exact-event observation of Keycloak OTP and mTLS enrollment."""

    schema_version: Literal["zt-keycloak-login-1"] = "zt-keycloak-login-1"
    algorithm: Literal["Ed25519"] = "Ed25519"
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    event_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    device_state: Literal["known", "revoked_verified_device"]
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$", repr=False)

    @model_validator(mode="after")
    def bounded_lifetime(self):
        if self.issued_at.utcoffset() is None or self.expires_at.utcoffset() is None:
            raise ValueError("login proof timestamps require timezone")
        if not 0 < (self.expires_at - self.issued_at).total_seconds() <= 30:
            raise ValueError("login proof lifetime must be at most 30 seconds")
        return self


class VerifiedLoginAnalysisRequest(StrictModel):
    event: SecurityEvent
    evidence: SignedLoginEvidence


class LoginDeliveryRequest(StrictModel):
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    collector_subject: str = Field(min_length=1, max_length=128)
    event: SecurityEvent
    evidence: SignedLoginEvidence | None = None

    wordpress_evidence: WordPressLoginEvidence | None = None

    @property
    def wordpress(self):
        return self.event.resource.resource_id == WORDPRESS_LOGIN_RESOURCE

    @model_serializer(mode="wrap")
    def omit_absent_wordpress_evidence(self, handler):
        body = handler(self)
        if self.wordpress_evidence is None:
            body.pop("wordpress_evidence", None)
        return body

    @model_validator(mode="after")
    def observed_login_only(self):
        if self.event.action != EventAction.LOGIN or self.event.ground_truth is not None:
            raise ValueError("delivery requires an observed login event")
        if self.wordpress:
            if self.evidence is not None or not re.fullmatch(r"wp-login-[a-f0-9]{32}", self.event.event_id):
                raise ValueError("WordPress login event binding is invalid")
        elif self.wordpress_evidence is not None:
            raise ValueError("WordPress evidence requires its dedicated resource")
        return self


class LoginDeliveryReceipt(StrictModel):
    result: AnalysisResult
    evidence_state: Literal["verified", "missing", "expired"]
    duplicate: bool


class SignedSessionSignal(SessionEvaluationRequest):
    schema_version: Literal["zt-signal-1"] = "zt-signal-1"
    algorithm: Literal["Ed25519"] = "Ed25519"
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    issued_at: datetime
    expires_at: datetime
    challenge_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{32,80}$")
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$", repr=False)

    @field_validator("issued_at", "expires_at")
    @classmethod
    def aware_time(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("signal validity requires timezone")
        return value

    @model_validator(mode="after")
    def valid_window(self):
        if not 0 < (self.expires_at - self.issued_at).total_seconds() <= 120:
            raise ValueError("signal lifetime must be at most 120 seconds")
        return self


class SignedPolicyComparisonRequest(PolicyComparisonParameters):
    signed_events: list[SignedSessionSignal] = Field(min_length=1, max_length=32)

    @field_validator("signed_events")
    @classmethod
    def validate_new_session_signals(cls, signals):
        if any(signal.expected_version != 0 or signal.challenge_id is not None for signal in signals):
            raise ValueError("comparison requires signed signals for new sessions")
        if len({signal.session_id for signal in signals}) != len(signals):
            raise ValueError("comparison session identifiers must be unique")
        if len({signal.event.event_id for signal in signals}) != len(signals):
            raise ValueError("comparison event identifiers must be unique")
        return signals
