from datetime import UTC, date, datetime
from enum import Enum
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_serializer,
    model_validator,
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ViolationType(str, Enum):
    NORMAL = "NORMAL"
    CREDENTIAL_ANOMALY = "CREDENTIAL_ANOMALY"
    UNMANAGED_DEVICE = "UNMANAGED_DEVICE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    ACCESS_POLICY_VIOLATION = "ACCESS_POLICY_VIOLATION"
    UNKNOWN = "UNKNOWN"


class RecommendedAction(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_MFA = "REQUIRE_MFA"
    REDUCE_PRIVILEGE = "REDUCE_PRIVILEGE"
    ISOLATE_SESSION = "ISOLATE_SESSION"
    HOLD_FOR_REVIEW = "HOLD_FOR_REVIEW"


class ReviewStatus(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING = "PENDING"
    IN_REVIEW = "IN_REVIEW"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"


class IncidentCaseStatus(str, Enum):
    NEW = "NEW"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class IntegrationDeliveryStatus(str, Enum):
    PENDING = "PENDING"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    DELIVERED = "DELIVERED"
    DEAD_LETTER = "DEAD_LETTER"


class ControlStatus(str, Enum):
    IMPLEMENTED = "implemented"
    PARTIAL = "partially_implemented"
    PLANNED = "planned"
    NOT_APPLICABLE = "not_applicable"


class ControlPriority(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"


class EvidenceKind(str, Enum):
    AUTOMATED_TEST = "automated_test"
    CODE = "code"
    CONFIGURATION = "configuration"
    DOCUMENTATION = "documentation"


class SigmaRuleLifecycle(str, Enum):
    DRAFT = "draft"
    APPROVED = "approved"
    RETIRED = "retired"


class SigmaRuleLevel(str, Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PublicReplayLabel(str, Enum):
    THREAT = "threat"
    BENIGN = "benign"


class EventAction(str, Enum):
    LOGIN = "LOGIN"
    READ = "READ"
    DOWNLOAD = "DOWNLOAD"
    ADMIN = "ADMIN"
    REMOTE_ACCESS = "REMOTE_ACCESS"


class ScenarioCategory(str, Enum):
    NORMAL = "NORMAL"
    NORMAL_EXCEPTION = "NORMAL_EXCEPTION"
    THREAT = "THREAT"


class ConditionOperator(str, Enum):
    EQUALS = "eq"
    NOT_EQUALS = "ne"
    GREATER_THAN = "gt"
    GREATER_THAN_OR_EQUAL = "gte"
    LESS_THAN = "lt"
    LESS_THAN_OR_EQUAL = "lte"
    IN = "in"
    NOT_IN = "not_in"


class ExceptionScope(StrictModel):
    user_ids: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list,
        max_length=20,
    )
    roles: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list,
        max_length=20,
    )
    resource_ids: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(
        default_factory=list,
        max_length=20,
    )
    resource_types: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list,
        max_length=20,
    )
    actions: list[EventAction] = Field(default_factory=list, max_length=5)
    max_download_volume_mb: float | None = Field(default=None, gt=0)


class PolicyException(StrictModel):
    exception_id: str = Field(pattern=r"^EXC-[A-Z0-9-]{3,48}$")
    approved_by: str = Field(min_length=2, max_length=64)
    reason: str = Field(min_length=5, max_length=300)
    valid_from: datetime
    valid_until: datetime
    scope: ExceptionScope

    @model_validator(mode="after")
    def validate_time_window(self) -> Self:
        for field_name, value in (
            ("valid_from", self.valid_from),
            ("valid_until", self.valid_until),
        ):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{field_name} must include a timezone")
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be later than valid_from")
        return self

    def applies_to(
        self,
        *,
        timestamp: datetime,
        user_id: str,
        role: str,
        resource_id: str,
        resource_type: str,
        action: EventAction,
        download_volume_mb: float,
    ) -> bool:
        scope = self.scope
        checks = (
            self.valid_from <= timestamp <= self.valid_until,
            not scope.user_ids or user_id in scope.user_ids,
            not scope.roles or role in scope.roles,
            not scope.resource_ids or resource_id in scope.resource_ids,
            not scope.resource_types or resource_type in scope.resource_types,
            not scope.actions or action in scope.actions,
            scope.max_download_volume_mb is None
            or download_volume_mb <= scope.max_download_volume_mb,
        )
        return all(checks)


class UserContext(StrictModel):
    user_id: str = Field(min_length=1, max_length=64)
    role: str = Field(min_length=1, max_length=64)
    department: str | None = Field(default=None, max_length=64)
    active: bool = True


class DeviceContext(StrictModel):
    device_id: str = Field(min_length=1, max_length=64)
    managed: bool
    security_posture: Literal["healthy", "unknown", "at_risk", "compromised"]


class NetworkContext(StrictModel):
    ip: str = Field(min_length=1, max_length=64)
    location: str = Field(min_length=1, max_length=64)
    access_method: Literal["office", "vpn", "remote", "unknown"] = "unknown"
    location_anomaly: bool = False


class ResourceContext(StrictModel):
    resource_id: str = Field(min_length=1, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    sensitivity: Literal["public", "internal", "high", "critical"]
    required_role: str | None = Field(default=None, max_length=64)


class AuthContext(StrictModel):
    authentication_result: Literal["success", "failure", "unknown"] = "unknown"
    mfa: Literal["not_required", "success", "failed", "unknown"] = "unknown"
    failed_attempts: int = Field(default=0, ge=0, le=100)
    session_age_minutes: int = Field(default=0, ge=0)


class BehaviorContext(StrictModel):
    new_device: bool = False
    unusual_time: bool = False
    request_rate: Literal["normal", "high"] = "normal"
    download_volume_mb: float = Field(default=0, ge=0)
    distinct_resources_10m: int = Field(default=1, ge=0)
    policy_exception_approved: bool = False
    policy_exception: PolicyException | None = None
    event_text: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def exception_requires_approval_flag(self) -> Self:
        if self.policy_exception_approved != (self.policy_exception is not None):
            raise ValueError(
                "policy_exception_approved must be true exactly when policy_exception is supplied"
            )
        return self


class GroundTruth(StrictModel):
    scenario_id: str
    risk_level: RiskLevel
    expected_action: RecommendedAction


class SecurityEvent(StrictModel):
    event_id: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    user: UserContext
    device: DeviceContext
    network: NetworkContext
    resource: ResourceContext
    action: EventAction
    auth_context: AuthContext
    behavior: BehaviorContext
    ground_truth: GroundTruth | None = None

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_have_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_context_consistency(self) -> Self:
        if self.action != EventAction.DOWNLOAD and self.behavior.download_volume_mb > 0:
            raise ValueError("download_volume_mb must be zero unless action is DOWNLOAD")
        if self.auth_context.mfa == "failed" and self.auth_context.failed_attempts == 0:
            raise ValueError("failed MFA requires at least one failed attempt")
        if self.action == EventAction.REMOTE_ACCESS and self.network.access_method not in {
            "remote",
            "vpn",
        }:
            raise ValueError("REMOTE_ACCESS requires a remote or vpn access method")

        exception = self.behavior.policy_exception
        if exception and not exception.applies_to(
            timestamp=self.timestamp,
            user_id=self.user.user_id,
            role=self.user.role,
            resource_id=self.resource.resource_id,
            resource_type=self.resource.resource_type,
            action=self.action,
            download_volume_mb=self.behavior.download_volume_mb,
        ):
            raise ValueError("policy_exception does not apply to this event context")
        return self

    def analysis_payload(self) -> dict:
        return self.model_dump(mode="json", exclude={"ground_truth"})


class OCSFFingerprint(StrictModel):
    algorithm_id: Literal[3] = 3
    algorithm: Literal["SHA-256"] = "SHA-256"
    value: str = Field(pattern=r"^[a-f0-9]{64}$")


class OCSFProduct(StrictModel):
    name: str = Field(min_length=2, max_length=120)
    vendor_name: str = Field(min_length=2, max_length=120)
    version: str = Field(min_length=1, max_length=40)


class OCSFMetadata(StrictModel):
    version: Literal["1.9.0"] = "1.9.0"
    uid: str = Field(min_length=1, max_length=128)
    correlation_uid: str = Field(min_length=1, max_length=128)
    original_time: str = Field(min_length=10, max_length=64)
    product: OCSFProduct


class OCSFUser(StrictModel):
    uid: str = Field(min_length=1, max_length=128)
    role: str = Field(min_length=1, max_length=64)


class OCSFActor(StrictModel):
    user: OCSFUser


class OCSFEndpoint(StrictModel):
    ip: str = Field(min_length=3, max_length=64)
    location: str = Field(min_length=1, max_length=120)


class OCSFDevice(StrictModel):
    uid: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)


class OCSFResource(StrictModel):
    uid: str = Field(min_length=1, max_length=128)
    type: str = Field(min_length=1, max_length=80)


class OCSFService(StrictModel):
    name: str = Field(min_length=2, max_length=120)


class OCSFAPI(StrictModel):
    operation: str = Field(min_length=2, max_length=120)
    service: OCSFService


class OCSFEvent(StrictModel):
    time: int = Field(ge=0)
    category_uid: Literal[3, 6]
    category_name: Literal["Identity & Access Management", "Application Activity"]
    class_uid: Literal[3002, 6003]
    class_name: Literal["Authentication", "API Activity"]
    activity_id: int = Field(ge=0, le=99)
    activity_name: str = Field(min_length=2, max_length=80)
    type_uid: int = Field(ge=0)
    type_name: str = Field(min_length=4, max_length=160)
    severity_id: Literal[1] = 1
    status_id: Literal[1, 2]
    status: Literal["Success", "Failure"]
    message: str = Field(min_length=5, max_length=500)
    metadata: OCSFMetadata
    actor: OCSFActor
    user: OCSFUser | None = None
    src_endpoint: OCSFEndpoint
    device: OCSFDevice
    resources: list[OCSFResource] = Field(min_length=1, max_length=20)
    api: OCSFAPI | None = None
    service: OCSFService | None = None
    is_mfa: bool | None = None
    is_remote: bool | None = None
    raw_data_hash: OCSFFingerprint
    unmapped: dict[str, object]

    @model_validator(mode="after")
    def validate_classification(self) -> Self:
        if self.type_uid != self.class_uid * 100 + self.activity_id:
            raise ValueError("type_uid must combine class_uid and activity_id")
        expected_category = 3 if self.class_uid == 3002 else 6
        if self.category_uid != expected_category:
            raise ValueError("category_uid does not match class_uid")
        if self.class_uid == 3002 and (self.user is None or self.service is None):
            raise ValueError("authentication events require user and service")
        if self.class_uid == 6003 and self.api is None:
            raise ValueError("API activity events require api details")
        return self


class NormalizationProvenance(StrictModel):
    source_format: Literal["zero-trust-security-event-v1"]
    source_event_id: str = Field(min_length=1, max_length=128)
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    target_schema: Literal["OCSF"]
    schema_version: Literal["1.9.0"]
    transformer_name: Literal["zero-trust-ocsf-mapper"]
    transformer_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    mapping_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class NormalizedSecurityEvent(StrictModel):
    event: OCSFEvent
    provenance: NormalizationProvenance


class SigmaRuleSummary(StrictModel):
    rule_id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=3, max_length=256)
    status: Literal["experimental", "test", "stable", "deprecated", "unsupported"]
    lifecycle: SigmaRuleLifecycle
    level: SigmaRuleLevel
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    tags: list[str] = Field(default_factory=list, max_length=30)
    test_case_ids: list[str] = Field(default_factory=list, max_length=50)


class SigmaDetectionMatch(SigmaRuleSummary):
    matched_selectors: list[str] = Field(min_length=1, max_length=30)


class SigmaDetectionResult(StrictModel):
    engine_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    specification_version: Literal["2.1.0"]
    ruleset_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    evaluated_rule_count: int = Field(ge=0)
    matches: list[SigmaDetectionMatch] = Field(default_factory=list, max_length=100)
    highest_level: SigmaRuleLevel | None = None


class DetectionPipelineResult(StrictModel):
    normalized: NormalizedSecurityEvent
    detection: SigmaDetectionResult


class CorrelationPolicy(StrictModel):
    window_minutes: int | None = Field(default=None, ge=1, le=1440)
    windows_minutes: list[int] = Field(
        default_factory=lambda: [5, 30, 1440],
        min_length=1,
        max_length=6,
    )
    minimum_distinct_rules: int = Field(default=2, ge=2, le=20)
    minimum_repeated_events: int = Field(default=3, ge=2, le=100)
    minimum_distinct_resources: int = Field(default=2, ge=2, le=100)

    @model_validator(mode="after")
    def validate_windows(self) -> Self:
        if "window_minutes" in self.model_fields_set and "windows_minutes" in self.model_fields_set:
            raise ValueError("use either window_minutes or windows_minutes, not both")
        windows = self.effective_windows_minutes
        if any(window < 1 or window > 1440 for window in windows):
            raise ValueError("correlation windows must be between 1 and 1440 minutes")
        if windows != sorted(set(windows)):
            raise ValueError("correlation windows must be unique and strictly ascending")
        return self

    @property
    def effective_windows_minutes(self) -> list[int]:
        if self.window_minutes is not None:
            return [self.window_minutes]
        return list(self.windows_minutes)


class CorrelationRequest(StrictModel):
    events: list[SecurityEvent] = Field(min_length=2, max_length=100)
    policy: CorrelationPolicy = Field(default_factory=CorrelationPolicy)


class IncidentFindingEvidence(StrictModel):
    source_event_id: str = Field(min_length=1, max_length=128)
    time: int = Field(ge=0)
    rule_id: str = Field(min_length=36, max_length=36)
    rule_title: str = Field(min_length=3, max_length=256)
    level: SigmaRuleLevel
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    resource_uid: str = Field(min_length=1, max_length=128)


class CorrelationEntityNode(StrictModel):
    entity_uid: str = Field(pattern=r"^ent-[a-f0-9]{32}$")
    entity_type: Literal["user", "source_ip", "device", "resource", "detection_rule"]
    value: str = Field(min_length=1, max_length=256)
    first_seen: int = Field(ge=0)
    last_seen: int = Field(ge=0)
    event_ids: list[str] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_observation_window(self) -> Self:
        if self.last_seen < self.first_seen:
            raise ValueError("entity last_seen must not be earlier than first_seen")
        return self


class CorrelationEntityEdge(StrictModel):
    edge_uid: str = Field(pattern=r"^edge-[a-f0-9]{32}$")
    source_entity_uid: str = Field(pattern=r"^ent-[a-f0-9]{32}$")
    target_entity_uid: str = Field(pattern=r"^ent-[a-f0-9]{32}$")
    relationship: Literal[
        "originated_from",
        "used_device",
        "accessed_resource",
        "triggered_rule",
    ]
    first_seen: int = Field(ge=0)
    last_seen: int = Field(ge=0)
    event_ids: list[str] = Field(min_length=1, max_length=100)
    observation_count: int = Field(ge=1, le=100)

    @model_validator(mode="after")
    def validate_observation_window(self) -> Self:
        if self.last_seen < self.first_seen:
            raise ValueError("edge last_seen must not be earlier than first_seen")
        return self


class CorrelationEntityGraph(StrictModel):
    node_count: int = Field(ge=0)
    edge_count: int = Field(ge=0)
    nodes: list[CorrelationEntityNode] = Field(default_factory=list, max_length=5000)
    edges: list[CorrelationEntityEdge] = Field(default_factory=list, max_length=20000)
    graph_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def validate_counts(self) -> Self:
        if self.node_count != len(self.nodes) or self.edge_count != len(self.edges):
            raise ValueError("entity graph counts must match node and edge lists")
        return self


class CorrelationWindowSummary(StrictModel):
    window_minutes: int = Field(ge=1, le=1440)
    evaluated_group_count: int = Field(ge=0)
    candidate_count: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    deduplicated_count: int = Field(ge=0)


class OCSFIncidentFinding(StrictModel):
    schema_version: Literal["1.9.0"] = "1.9.0"
    time: int = Field(ge=0)
    category_uid: Literal[2] = 2
    category_name: Literal["Findings"] = "Findings"
    class_uid: Literal[2005] = 2005
    class_name: Literal["Incident Finding"] = "Incident Finding"
    activity_id: Literal[1] = 1
    activity_name: Literal["Create"] = "Create"
    type_uid: Literal[200501] = 200501
    type_name: Literal["Incident Finding: Create"] = "Incident Finding: Create"
    status_id: Literal[1] = 1
    status: Literal["New"] = "New"
    severity_id: Literal[3, 4, 5]
    incident_uid: str = Field(pattern=r"^inc-[a-f0-9]{32}$")
    title: str = Field(min_length=5, max_length=200)
    desc: str = Field(min_length=10, max_length=500)
    confidence_score: int = Field(ge=0, le=100)
    window_minutes: int = Field(ge=1, le=1440)
    start_time: int = Field(ge=0)
    end_time: int = Field(ge=0)
    assignee_group: Literal["Security Operations"] = "Security Operations"
    finding_info_list: list[IncidentFindingEvidence] = Field(min_length=2, max_length=200)
    event_ids: list[str] = Field(min_length=2, max_length=100)
    user_ids: list[str] = Field(min_length=1, max_length=100)
    source_ips: list[str] = Field(min_length=1, max_length=100)
    device_ids: list[str] = Field(min_length=1, max_length=100)
    resource_ids: list[str] = Field(min_length=1, max_length=100)
    attack_tags: list[str] = Field(default_factory=list, max_length=100)
    entity_uids: list[str] = Field(min_length=1, max_length=500)
    correlation_reasons: list[
        Literal["multi_rule_attack_chain", "repeated_detection_across_resources"]
    ] = Field(min_length=1, max_length=2)
    requires_human_review: Literal[True] = True
    tenant_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")

    @model_validator(mode="after")
    def validate_incident_window(self) -> Self:
        if self.end_time < self.start_time:
            raise ValueError("incident end_time must not be earlier than start_time")
        if self.time < self.end_time:
            raise ValueError("incident creation time must not precede its final finding")
        return self


class CorrelationResult(StrictModel):
    correlation_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    ocsf_schema_version: Literal["1.9.0"] = "1.9.0"
    analyzed_event_count: int = Field(ge=0)
    finding_count: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    windows_evaluated: list[int] = Field(min_length=1, max_length=6)
    window_summaries: list[CorrelationWindowSummary] = Field(min_length=1, max_length=6)
    entity_graph: CorrelationEntityGraph
    incidents: list[OCSFIncidentFinding] = Field(default_factory=list, max_length=100)


class IncidentCaseHistoryEntry(StrictModel):
    sequence: int = Field(ge=1, le=100)
    from_status: IncidentCaseStatus | None = None
    to_status: IncidentCaseStatus
    changed_at: datetime
    actor_id: str = Field(min_length=1, max_length=128)
    note: str = Field(min_length=3, max_length=500)
    assignee: str | None = Field(default=None, min_length=2, max_length=128)
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("changed_at")
    @classmethod
    def validate_changed_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("changed_at must include a timezone")
        return value


class IncidentCase(StrictModel):
    case_id: str = Field(pattern=r"^case-[a-f0-9]{32}$")
    incident_uid: str = Field(pattern=r"^inc-[a-f0-9]{32}$")
    title: str = Field(min_length=5, max_length=200)
    severity_id: Literal[3, 4, 5]
    status: IncidentCaseStatus = IncidentCaseStatus.NEW
    tenant_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    assignee: str | None = Field(default=None, min_length=2, max_length=128)
    created_at: datetime
    updated_at: datetime
    version: int = Field(ge=1, le=100)
    incident: OCSFIncidentFinding
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    history: list[IncidentCaseHistoryEntry] = Field(min_length=1, max_length=100)
    requires_human_review: Literal[True] = True
    response_mode: Literal["simulation"] = "simulation"

    @model_validator(mode="after")
    def validate_case_consistency(self) -> Self:
        for field_name, value in (
            ("created_at", self.created_at),
            ("updated_at", self.updated_at),
        ):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{field_name} must include a timezone")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must not precede created_at")
        if self.incident_uid != self.incident.incident_uid:
            raise ValueError("case incident_uid must match the incident snapshot")
        if self.tenant_id != self.incident.tenant_id:
            raise ValueError("case tenant_id must match the incident snapshot")
        if self.title != self.incident.title or self.severity_id != self.incident.severity_id:
            raise ValueError("case title and severity must match the incident snapshot")
        if self.version != len(self.history):
            raise ValueError("case version must match the history length")
        for index, entry in enumerate(self.history, start=1):
            if entry.sequence != index:
                raise ValueError("case history sequence must be contiguous")
            if entry.evidence_sha256 != self.evidence_sha256:
                raise ValueError("case history must retain the immutable evidence digest")
            if index == 1:
                if entry.from_status is not None or entry.to_status != IncidentCaseStatus.NEW:
                    raise ValueError("case history must begin with NEW")
            else:
                previous = self.history[index - 2]
                if entry.from_status != previous.to_status:
                    raise ValueError("case history status chain is invalid")
            if index > 1 and entry.changed_at < self.history[index - 2].changed_at:
                raise ValueError("case history timestamps must be monotonic")
        if self.status != self.history[-1].to_status:
            raise ValueError("case status must match the latest history entry")
        if self.updated_at != self.history[-1].changed_at:
            raise ValueError("case updated_at must match the latest history entry")
        return self


class IncidentCaseCreateRequest(CorrelationRequest):
    note: str = Field(
        default="Case created from correlated incident evidence.",
        min_length=3,
        max_length=500,
    )

    @field_validator("note")
    @classmethod
    def normalize_note(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("note must contain at least three visible characters")
        return normalized


class IncidentCaseCreateResult(StrictModel):
    correlation: CorrelationResult
    created_case_count: int = Field(ge=0, le=100)
    reused_case_count: int = Field(ge=0, le=100)
    cases: list[IncidentCase] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def validate_counts(self) -> Self:
        if self.created_case_count + self.reused_case_count != len(self.cases):
            raise ValueError("case creation counts must match returned cases")
        return self


class IncidentCaseUpdateRequest(StrictModel):
    status: IncidentCaseStatus
    expected_version: int = Field(ge=1, le=99)
    assignee: str | None = Field(default=None, min_length=2, max_length=128)
    note: str = Field(min_length=3, max_length=500)

    @field_validator("assignee")
    @classmethod
    def normalize_assignee(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if len(normalized) < 2:
            raise ValueError("assignee must contain at least two visible characters")
        return normalized

    @field_validator("note")
    @classmethod
    def normalize_update_note(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("note must contain at least three visible characters")
        return normalized


class IncidentCaseMetrics(StrictModel):
    total_cases: int = Field(ge=0)
    open_case_count: int = Field(ge=0)
    unassigned_case_count: int = Field(ge=0)
    status_counts: dict[str, int]
    latest_case_id: str | None = None


class IncidentCaseIntegrationData(StrictModel):
    case_id: str = Field(pattern=r"^case-[a-f0-9]{32}$")
    incident_uid: str = Field(pattern=r"^inc-[a-f0-9]{32}$")
    case_version: int = Field(ge=1, le=100)
    status: IncidentCaseStatus
    previous_status: IncidentCaseStatus | None = None
    severity_id: Literal[3, 4, 5]
    title: str = Field(min_length=5, max_length=200)
    assignee: str | None = Field(default=None, min_length=2, max_length=128)
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    response_mode: Literal["simulation"] = "simulation"
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value


class IncidentCaseCloudEvent(StrictModel):
    specversion: Literal["1.0"] = "1.0"
    id: str = Field(pattern=r"^evt-[a-f0-9]{32}$")
    source: str = Field(pattern=r"^/tenants/[a-zA-Z0-9._-]+/cases$")
    type: Literal[
        "io.blue-semester.secops.incident-case.created",
        "io.blue-semester.secops.incident-case.status-changed",
    ]
    subject: str = Field(pattern=r"^case-[a-f0-9]{32}$")
    time: datetime
    datacontenttype: Literal["application/json"] = "application/json"
    dataschema: Literal["https://schema.ocsf.io/1.9.0/classes/incident_finding"] = (
        "https://schema.ocsf.io/1.9.0/classes/incident_finding"
    )
    tenant_id: str = Field(pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    data: IncidentCaseIntegrationData
    data_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def validate_event_contract(self) -> Self:
        if self.time.tzinfo is None or self.time.utcoffset() is None:
            raise ValueError("CloudEvent time must include a timezone")
        if self.subject != self.data.case_id:
            raise ValueError("CloudEvent subject must match the case identifier")
        if self.time != self.data.occurred_at:
            raise ValueError("CloudEvent time must match the case occurrence time")
        if self.data.case_version == 1:
            if self.type != "io.blue-semester.secops.incident-case.created":
                raise ValueError("case version 1 must use the created event type")
            if self.data.previous_status is not None:
                raise ValueError("created case events cannot have a previous status")
        elif self.type != "io.blue-semester.secops.incident-case.status-changed":
            raise ValueError("later case versions must use the status-changed event type")
        return self


class IntegrationDeliveryHistoryEntry(StrictModel):
    sequence: int = Field(ge=1, le=20)
    status: IntegrationDeliveryStatus
    recorded_at: datetime
    actor_id: str = Field(min_length=1, max_length=128)
    note: str = Field(min_length=3, max_length=500)
    attempt_number: int = Field(ge=0, le=10)
    error_code: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{2,63}$")

    @field_validator("recorded_at")
    @classmethod
    def validate_recorded_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("recorded_at must include a timezone")
        return value


class IntegrationOutboxRecord(StrictModel):
    event: IncidentCaseCloudEvent
    status: IntegrationDeliveryStatus = IntegrationDeliveryStatus.PENDING
    version: int = Field(ge=1, le=20)
    attempt_count: int = Field(default=0, ge=0, le=10)
    max_attempts: int = Field(default=3, ge=1, le=10)
    next_attempt_at: datetime | None = None
    delivered_at: datetime | None = None
    last_error_code: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    history: list[IntegrationDeliveryHistoryEntry] = Field(min_length=1, max_length=20)
    delivery_mode: Literal["simulation"] = "simulation"

    @model_validator(mode="after")
    def validate_delivery_state(self) -> Self:
        for field_name, value in (
            ("next_attempt_at", self.next_attempt_at),
            ("delivered_at", self.delivered_at),
        ):
            if value is not None and (value.tzinfo is None or value.utcoffset() is None):
                raise ValueError(f"{field_name} must include a timezone")
        if self.version != len(self.history):
            raise ValueError("outbox version must match the history length")
        for index, entry in enumerate(self.history, start=1):
            if entry.sequence != index:
                raise ValueError("delivery history sequence must be contiguous")
            if index > 1 and entry.recorded_at < self.history[index - 2].recorded_at:
                raise ValueError("delivery history timestamps must be monotonic")
        if self.status != self.history[-1].status:
            raise ValueError("delivery status must match the latest history entry")
        if self.attempt_count != self.history[-1].attempt_number:
            raise ValueError("attempt count must match the latest history entry")
        if self.attempt_count > self.max_attempts:
            raise ValueError("attempt count cannot exceed max_attempts")
        if self.status == IntegrationDeliveryStatus.PENDING:
            if self.attempt_count != 0 or self.next_attempt_at is None:
                raise ValueError("pending deliveries require an initial due time")
        elif self.status == IntegrationDeliveryStatus.RETRY_SCHEDULED:
            if self.next_attempt_at is None or self.last_error_code is None:
                raise ValueError("scheduled retries require a due time and error code")
        elif self.status == IntegrationDeliveryStatus.DELIVERED:
            if self.delivered_at is None or self.next_attempt_at is not None:
                raise ValueError("delivered events require delivered_at and no retry time")
            if self.last_error_code is not None:
                raise ValueError("delivered events cannot retain an error code")
        elif self.status == IntegrationDeliveryStatus.DEAD_LETTER and (
            self.last_error_code is None or self.next_attempt_at is not None
        ):
            raise ValueError("dead-letter events require an error and no retry time")
        return self


class IntegrationDeliveryUpdateRequest(StrictModel):
    outcome: Literal["delivered", "retryable_failure", "permanent_failure"]
    expected_version: int = Field(ge=1, le=19)
    error_code: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    note: str = Field(min_length=3, max_length=500)

    @field_validator("note")
    @classmethod
    def normalize_delivery_note(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("note must contain at least three visible characters")
        return normalized

    @model_validator(mode="after")
    def validate_outcome(self) -> Self:
        if self.outcome == "delivered" and self.error_code is not None:
            raise ValueError("delivered outcomes cannot include an error code")
        if self.outcome != "delivered" and self.error_code is None:
            raise ValueError("failed outcomes require an error code")
        return self


class IntegrationOutboxMetrics(StrictModel):
    total_events: int = Field(ge=0)
    pending_count: int = Field(ge=0)
    retry_scheduled_count: int = Field(ge=0)
    due_count: int = Field(ge=0)
    delivered_count: int = Field(ge=0)
    dead_letter_count: int = Field(ge=0)
    latest_event_id: str | None = None


class IntegrationReconcileResult(StrictModel):
    scanned_case_count: int = Field(ge=0)
    created_event_count: int = Field(ge=0)
    reused_event_count: int = Field(ge=0)


class PublicReplayDataset(StrictModel):
    dataset_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    title: str = Field(min_length=5, max_length=160)
    provider: str = Field(min_length=2, max_length=120)
    adapter: Literal[
        "windows_event_xml",
        "wiz_audit_json",
        "aws_cloudtrail_console_login",
    ]
    fixture_name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,120}$")
    source_url: str = Field(pattern=r"^https://", max_length=700)
    source_revision: str = Field(pattern=r"^[a-f0-9]{40}$")
    source_artifact_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    fixture_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    license: Literal["Apache-2.0", "MIT"]
    expected_label: PublicReplayLabel
    expected_rule_ids: list[
        Annotated[str, Field(pattern=r"^[a-f0-9]{8}-[a-f0-9-]{27}$")]
    ] = Field(default_factory=list, max_length=20)
    expected_finding_count: int = Field(ge=0, le=1000)
    expected_incident_count: int = Field(ge=0, le=100)
    expected_incident_windows_minutes: list[int] = Field(default_factory=list, max_length=100)
    expected_entity_node_count: int = Field(ge=0, le=5000)
    expected_entity_edge_count: int = Field(ge=0, le=20000)
    expected_deduplicated_count: int = Field(ge=0, le=1000)
    attack_techniques: list[str] = Field(default_factory=list, max_length=20)
    record_count: int = Field(ge=1, le=1000)

    @model_validator(mode="after")
    def validate_expected_outcome(self) -> Self:
        has_positive_label = self.expected_label == PublicReplayLabel.THREAT
        if has_positive_label != bool(self.expected_rule_ids):
            raise ValueError("threat datasets require expected rules and benign datasets forbid them")
        if has_positive_label != (self.expected_finding_count > 0):
            raise ValueError("threat datasets require findings and benign datasets require zero")
        if len(set(self.expected_rule_ids)) != len(self.expected_rule_ids):
            raise ValueError("expected rule identifiers must be unique")
        if len(self.expected_incident_windows_minutes) != self.expected_incident_count:
            raise ValueError("expected incident windows must match expected incident count")
        if self.expected_incident_windows_minutes != sorted(
            self.expected_incident_windows_minutes
        ):
            raise ValueError("expected incident windows must be sorted")
        return self


class PublicReplayRecordResult(StrictModel):
    source_record_id: str = Field(min_length=1, max_length=128)
    raw_record_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    converted_event: SecurityEvent
    normalized: NormalizedSecurityEvent
    detection: SigmaDetectionResult


class PublicReplayResult(StrictModel):
    dataset: PublicReplayDataset
    adapter_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    records: list[PublicReplayRecordResult] = Field(min_length=1, max_length=1000)
    finding_count: int = Field(ge=0)
    window_summaries: list[CorrelationWindowSummary] = Field(min_length=1, max_length=6)
    entity_graph: CorrelationEntityGraph
    incidents: list[OCSFIncidentFinding] = Field(default_factory=list, max_length=100)
    detection_expectation_met: bool
    incident_expectation_met: bool
    expectation_met: bool


class PublicReplaySuiteResult(StrictModel):
    replay_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    dataset_count: int = Field(ge=1)
    event_count: int = Field(ge=1)
    finding_count: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    expectations_met: bool
    results: list[PublicReplayResult] = Field(min_length=1, max_length=20)


class DetectionQualityTargets(StrictModel):
    minimum_dataset_count: int = Field(default=3, ge=1, le=100)
    minimum_precision: float = Field(default=0.95, ge=0, le=1)
    minimum_recall: float = Field(default=0.95, ge=0, le=1)
    minimum_f1: float = Field(default=0.95, ge=0, le=1)
    maximum_false_positive_rate: float = Field(default=0.05, ge=0, le=1)
    minimum_parse_success_rate: float = Field(default=1.0, ge=0, le=1)
    minimum_mapping_completeness: float = Field(default=1.0, ge=0, le=1)
    minimum_rule_coverage_rate: float = Field(default=0.3, ge=0, le=1)


class DetectionConfusionCounts(StrictModel):
    true_positive: int = Field(ge=0)
    false_positive: int = Field(ge=0)
    false_negative: int = Field(ge=0)
    true_negative: int = Field(ge=0)


class RuleDetectionQuality(StrictModel):
    rule_id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=3, max_length=256)
    evaluation_status: Literal["evaluated", "no_positive_support"]
    positive_support: int = Field(ge=0)
    negative_support: int = Field(ge=0)
    confusion: DetectionConfusionCounts
    precision: float | None = Field(default=None, ge=0, le=1)
    recall: float | None = Field(default=None, ge=0, le=1)
    f1: float | None = Field(default=None, ge=0, le=1)
    false_positive_rate: float = Field(ge=0, le=1)
    targets_met: bool | None = None


class DetectionQualityReport(StrictModel):
    evaluation_scope: Literal["public_fixture_regression"] = "public_fixture_regression"
    expanded_benchmark_endpoint: str = "/evaluation/detection-benchmark"
    evaluation_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    manifest_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    ruleset_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    evaluation_fingerprint_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    dataset_count: int = Field(ge=1)
    declared_record_count: int = Field(ge=1)
    parsed_record_count: int = Field(ge=0)
    parse_failure_count: int = Field(ge=0)
    parse_success_rate: float = Field(ge=0, le=1)
    mapped_field_count: int = Field(ge=0)
    required_field_count: int = Field(ge=1)
    mapping_completeness: float = Field(ge=0, le=1)
    confusion: DetectionConfusionCounts
    precision: float = Field(ge=0, le=1)
    recall: float = Field(ge=0, le=1)
    f1: float = Field(ge=0, le=1)
    false_positive_rate: float = Field(ge=0, le=1)
    approved_rule_count: int = Field(ge=1)
    supported_rule_count: int = Field(ge=0)
    rule_coverage_rate: float = Field(ge=0, le=1)
    targets: DetectionQualityTargets
    targets_met: dict[str, bool]
    gate_passed: bool
    rules: list[RuleDetectionQuality] = Field(min_length=1, max_length=100)


class IncidentQualityTargets(StrictModel):
    minimum_dataset_count: int = Field(default=3, ge=1, le=100)
    minimum_positive_dataset_support: int = Field(default=1, ge=1, le=100)
    minimum_negative_dataset_support: int = Field(default=2, ge=1, le=100)
    minimum_precision: float = Field(default=0.95, ge=0, le=1)
    minimum_recall: float = Field(default=0.95, ge=0, le=1)
    minimum_f1: float = Field(default=0.95, ge=0, le=1)
    maximum_false_positive_rate: float = Field(default=0.05, ge=0, le=1)
    minimum_window_accuracy: float = Field(default=1.0, ge=0, le=1)
    minimum_graph_structure_accuracy: float = Field(default=1.0, ge=0, le=1)
    minimum_deduplication_accuracy: float = Field(default=1.0, ge=0, le=1)


class IncidentDatasetQuality(StrictModel):
    dataset_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    expected_incident_count: int = Field(ge=0)
    observed_incident_count: int = Field(ge=0)
    expected_windows_minutes: list[int] = Field(default_factory=list, max_length=100)
    observed_windows_minutes: list[int] = Field(default_factory=list, max_length=100)
    expected_entity_node_count: int = Field(ge=0)
    observed_entity_node_count: int = Field(ge=0)
    expected_entity_edge_count: int = Field(ge=0)
    observed_entity_edge_count: int = Field(ge=0)
    expected_deduplicated_count: int = Field(ge=0)
    observed_deduplicated_count: int = Field(ge=0)
    incident_classification_correct: bool
    window_match: bool
    graph_structure_match: bool
    deduplication_match: bool


class IncidentQualityReport(StrictModel):
    evaluation_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    manifest_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    correlation_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    evaluation_fingerprint_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    dataset_count: int = Field(ge=1)
    positive_dataset_support: int = Field(ge=0)
    negative_dataset_support: int = Field(ge=0)
    confusion: DetectionConfusionCounts
    precision: float = Field(ge=0, le=1)
    recall: float = Field(ge=0, le=1)
    f1: float = Field(ge=0, le=1)
    false_positive_rate: float = Field(ge=0, le=1)
    window_evaluated_dataset_count: int = Field(ge=0)
    window_match_count: int = Field(ge=0)
    window_accuracy: float = Field(ge=0, le=1)
    graph_structure_match_count: int = Field(ge=0)
    graph_structure_accuracy: float = Field(ge=0, le=1)
    deduplication_match_count: int = Field(ge=0)
    deduplication_accuracy: float = Field(ge=0, le=1)
    targets: IncidentQualityTargets
    targets_met: dict[str, bool]
    gate_passed: bool
    datasets: list[IncidentDatasetQuality] = Field(min_length=1, max_length=100)


class SecurityAssessment(StrictModel):
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    violation_type: ViolationType
    rationale: str = Field(min_length=5, max_length=1000)
    recommended_action: RecommendedAction
    confidence: float = Field(ge=0, le=1)
    evidence: list[Annotated[str, Field(min_length=1, max_length=160)]] = Field(
        default_factory=list,
        max_length=20,
    )
    requires_human_review: bool


class PolicyDecision(StrictModel):
    mode: Literal["simulation"] = "simulation"
    action: RecommendedAction
    allowed: bool = Field(
        description="권고가 응답 허용 목록에 속하는지 여부이며 보호 자원 접근 허가가 아닙니다."
    )
    requires_human_review: bool
    reason: str
    controls_applied: list[str] = Field(default_factory=list, max_length=20)
    exception_id: str | None = None


class VerifiedReviewControls(StrictModel):
    scope: Literal["verified_review_advisory_only"] = "verified_review_advisory_only"
    action_before_guard: RecommendedAction
    action_after_guard: RecommendedAction
    action_adjusted: bool = Field(strict=True)
    allow_recommendation_supported: bool = Field(strict=True)
    restrictions: list[
        Literal[
            "verified_provenance_incomplete",
            "server_policy_requirements_not_satisfied",
            "current_session_not_usable",
            "remote_review_denied",
            "execution_scope_not_proven",
        ]
    ] = Field(default_factory=list, max_length=5)

    @model_validator(mode="after")
    def consistent_recommendation_control(self) -> Self:
        changed = self.action_before_guard != self.action_after_guard
        if self.action_adjusted != changed or (
            changed
            and (
                self.action_before_guard != RecommendedAction.ALLOW
                or self.action_after_guard != RecommendedAction.HOLD_FOR_REVIEW
            )
        ):
            raise ValueError("verified review action transition is inconsistent")
        if self.allow_recommendation_supported == bool(self.restrictions):
            raise ValueError("verified review support and restrictions disagree")
        if len(self.restrictions) != len(set(self.restrictions)):
            raise ValueError("verified review restrictions must be distinct")
        return self


class WordPressLoginReview(StrictModel):
    disposition: Literal["review", "policy_denied", "service_fault_after_authentication", "accepted", "invalid", "repeated_invalid"]
    evidence_state: Literal["missing", "expired", "verified"]
    request_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    source_digest_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    records_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def verified_scope(self):
        metadata = (self.request_id, self.source_digest_sha256, self.records_sha256)
        if self.evidence_state == "verified":
            if self.disposition == "review" or not all(metadata):
                raise ValueError("verified WordPress review requires correlated evidence")
        elif self.disposition != "review" or any(metadata):
            raise ValueError("unverified WordPress review cannot assert evidence")
        return self


class VerifiedLoginDetection(StrictModel):
    disposition: Literal["no_signal", "review", "priority_review"]
    mfa_verified: Literal[True] = True
    device_state: Literal["known", "revoked_verified_device"]
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    observed_at: datetime


class DelayedLoginReview(StrictModel):
    reason: Literal["expired_revoked_device_observation"] = "expired_revoked_device_observation"
    source_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    observed_at: datetime
    evidence_expired_at: datetime

    @model_validator(mode="after")
    def validate_observation_window(self) -> Self:
        if (
            self.observed_at.utcoffset() is None
            or self.evidence_expired_at.utcoffset() is None
            or not 0 < (self.evidence_expired_at - self.observed_at).total_seconds() <= 30
        ):
            raise ValueError("delayed login review requires the original bounded observation window")
        return self


HybridFallbackReason = Literal[
    "timeout", "provider_error", "invalid_response", "review_error", "provider_cooldown"
]
HybridRoutingState = Literal["rule_only", "model_reviewed", "rule_fallback"]
HybridRoutingFilter = Literal[HybridRoutingState, "unknown_history"]


class HybridAnalysisRouting(StrictModel):
    state: HybridRoutingState
    fallback_reason: HybridFallbackReason | None = None

    @model_validator(mode="after")
    def validate_fallback_reason(self) -> Self:
        if (self.state == "rule_fallback") != (self.fallback_reason is not None):
            raise ValueError("fallback reason must describe a rule fallback")
        return self


class AnalysisResult(StrictModel):
    analysis_id: str = Field(default_factory=lambda: uuid4().hex)
    event_id: str
    analyzer: Literal["rule", "openai", "hybrid"]
    assessment: SecurityAssessment
    policy_decision: PolicyDecision
    normalized_event: NormalizedSecurityEvent | None = None
    detection: SigmaDetectionResult | None = None
    verified_login_detection: VerifiedLoginDetection | None = None
    wordpress_login_review: WordPressLoginReview | None = None
    delayed_login_review: DelayedLoginReview | None = None
    login_delivery_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    remote_review_followup_of: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    verification_context: dict[str, object] | None = None
    llm_trace: dict[str, object] | None = None
    hybrid_routing: HybridAnalysisRouting | None = None
    verified_review_controls: VerifiedReviewControls | None = None
    latency_ms: float = Field(ge=0)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tenant_id: str = Field(default="local", pattern=r"^[a-zA-Z0-9._-]{1,64}$")
    actor_id: str = Field(default="local-operator", min_length=1, max_length=128)
    request_id: str = Field(default="legacy", min_length=1, max_length=128)
    review_status: ReviewStatus
    reviewer: str | None = Field(default=None, min_length=2, max_length=64)
    review_note: str | None = Field(default=None, min_length=3, max_length=500)
    review_updated_at: datetime | None = None

    @model_serializer(mode="wrap")
    def omit_absent_verification_context(self, handler):
        value = handler(self)
        if self.verified_login_detection is None:
            value.pop("verified_login_detection", None)
        if self.wordpress_login_review is None:
            value.pop("wordpress_login_review", None)
        if self.delayed_login_review is None:
            value.pop("delayed_login_review", None)
        if self.login_delivery_sha256 is None:
            value.pop("login_delivery_sha256", None)
        if self.remote_review_followup_of is None:
            value.pop("remote_review_followup_of", None)
        if self.verification_context is None:
            value.pop("verification_context", None)
        if self.llm_trace is None:
            value.pop("llm_trace", None)
        if self.hybrid_routing is None:
            value.pop("hybrid_routing", None)
        if self.verified_review_controls is None:
            value.pop("verified_review_controls", None)
        return value

    @model_validator(mode="before")
    @classmethod
    def default_review_status(cls, value: object) -> object:
        if not isinstance(value, dict) or "review_status" in value:
            return value
        decision = value.get("policy_decision")
        if isinstance(decision, dict):
            requires_review = bool(decision.get("requires_human_review"))
        else:
            requires_review = bool(getattr(decision, "requires_human_review", False))
        return {
            **value,
            "review_status": (
                ReviewStatus.PENDING if requires_review else ReviewStatus.NOT_REQUIRED
            ),
        }

    @model_validator(mode="after")
    def validate_review_metadata(self) -> Self:
        if self.delayed_login_review is not None and (
            self.login_delivery_sha256 is None
            or self.verified_login_detection is not None
            or self.verification_context is not None
            or not self.policy_decision.requires_human_review
            or self.policy_decision.action == RecommendedAction.ALLOW
        ):
            raise ValueError("delayed login observations require an operator review on a durable delivery")
        if self.wordpress_login_review is not None and (
            self.login_delivery_sha256 is None
            or self.verified_login_detection is not None
            or self.delayed_login_review is not None
            or self.verification_context is not None
            or (
                self.wordpress_login_review.disposition in {"review", "policy_denied", "repeated_invalid"}
                and not self.policy_decision.requires_human_review
            )
        ):
            raise ValueError("WordPress evidence requires a scoped durable login delivery")
        active_statuses = {
            ReviewStatus.IN_REVIEW,
            ReviewStatus.RESOLVED,
            ReviewStatus.DISMISSED,
        }
        if self.review_status in active_statuses:
            if self.reviewer is None or self.review_updated_at is None:
                raise ValueError("reviewer and review_updated_at are required for reviewed results")
            if (
                self.review_status in {ReviewStatus.RESOLVED, ReviewStatus.DISMISSED}
                and not self.review_note
            ):
                raise ValueError("resolved or dismissed reviews require a note")
        elif any((self.reviewer, self.review_note, self.review_updated_at)):
            raise ValueError("unreviewed results cannot contain review metadata")
        if self.review_updated_at is not None and (
            self.review_updated_at.tzinfo is None
            or self.review_updated_at.utcoffset() is None
        ):
            raise ValueError("review_updated_at must include a timezone")
        return self


class AuditResultPage(StrictModel):
    items: list[AnalysisResult] = Field(max_length=100)
    total_matches: int = Field(ge=0)
    page_cursor: str = Field(min_length=1, max_length=2048, pattern=r"^[A-Za-z0-9_-]+$")
    next_cursor: str | None = Field(default=None, max_length=2048)
    snapshot_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    snapshot_created_at: datetime
    snapshot_expires_at: datetime
    snapshot_mode: Literal["sqlite_prefix", "unchanged_local_view"]
    historical_audit_snapshot: Literal[True] = True


class ReviewUpdateRequest(StrictModel):
    status: ReviewStatus
    reviewer: str | None = Field(default=None, min_length=2, max_length=64)
    note: str | None = Field(default=None, min_length=3, max_length=500)

    @field_validator("reviewer")
    @classmethod
    def normalize_reviewer(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if len(normalized) < 2:
            raise ValueError("reviewer must contain at least two visible characters")
        return normalized

    @field_validator("note")
    @classmethod
    def normalize_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("note must contain at least three visible characters")
        return normalized

    @model_validator(mode="after")
    def validate_review_transition_request(self) -> Self:
        if self.status in {ReviewStatus.NOT_REQUIRED, ReviewStatus.PENDING}:
            raise ValueError("review updates require an active or terminal status")
        if self.status in {ReviewStatus.RESOLVED, ReviewStatus.DISMISSED} and not self.note:
            raise ValueError("resolved or dismissed reviews require a note")
        return self


class BatchAnalysisRequest(StrictModel):
    events: list[SecurityEvent] = Field(min_length=1, max_length=20)


class BatchAnalysisResult(StrictModel):
    analyzer: Literal["rule", "openai", "hybrid"]
    requested: int = Field(ge=1, le=20)
    completed: int = Field(ge=0, le=20)
    results: list[AnalysisResult]


class AuditAnalysisLatency(StrictModel):
    average_ms: float = Field(ge=0)
    p95_ms: float = Field(ge=0)


class HybridRoutingSummary(StrictModel):
    rule_only: int = Field(default=0, ge=0)
    model_reviewed: int = Field(default=0, ge=0)
    rule_fallback: int = Field(default=0, ge=0)
    unknown_history: int = Field(default=0, ge=0)
    fallback_reason_counts: dict[HybridFallbackReason, Annotated[int, Field(ge=0)]] = Field(
        default_factory=dict,
    )
    latency_by_route: dict[HybridRoutingFilter, AuditAnalysisLatency] = Field(default_factory=dict)
    latency_by_fallback_reason: dict[HybridFallbackReason, AuditAnalysisLatency] = Field(default_factory=dict)


class HybridRoutingWindow(StrictModel):
    analyzed_from: datetime
    analyzed_before: datetime
    summary: HybridRoutingSummary


class MetricsSummary(StrictModel):
    total_analyses: int = Field(ge=0)
    risk_counts: dict[str, int]
    action_counts: dict[str, int]
    analyzer_counts: dict[str, int]
    review_counts: dict[str, int]
    pending_review_count: int = Field(default=0, ge=0)
    latest_event_id: str | None = None
    average_latency_ms: float = Field(default=0, ge=0)
    p95_latency_ms: float = Field(default=0, ge=0)
    hybrid_routing: HybridRoutingSummary | None = None
    hybrid_recent_hour: HybridRoutingWindow | None = None


class ControlSource(StrictModel):
    framework: str = Field(min_length=2, max_length=120)
    reference: str = Field(min_length=2, max_length=200)
    url: str = Field(pattern=r"^https://", max_length=500)


class ControlEvidence(StrictModel):
    evidence_id: str = Field(pattern=r"^EVD-[A-Z0-9-]{3,64}$")
    kind: EvidenceKind
    location: str = Field(min_length=3, max_length=300)
    description: str = Field(min_length=5, max_length=300)


class ControlRecord(StrictModel):
    control_id: str = Field(pattern=r"^[A-Z][A-Z0-9]{1,7}-\d{2}$")
    title: str = Field(min_length=3, max_length=160)
    domain: str = Field(pattern=r"^[a-z][a-z0-9_]{2,39}$")
    priority: ControlPriority
    status: ControlStatus
    owner_role: str = Field(min_length=2, max_length=80)
    objective: str = Field(min_length=10, max_length=500)
    acceptance_criteria: list[Annotated[str, Field(min_length=5, max_length=300)]] = Field(
        min_length=1,
        max_length=12,
    )
    sources: list[ControlSource] = Field(min_length=1, max_length=12)
    evidence: list[ControlEvidence] = Field(default_factory=list, max_length=30)
    reviewed_on: date
    review_due_on: date
    target_version: str = Field(min_length=1, max_length=40)

    @model_validator(mode="after")
    def validate_assurance_claim(self) -> Self:
        if self.review_due_on <= self.reviewed_on:
            raise ValueError("review_due_on must be later than reviewed_on")
        evidence_kinds = {item.kind for item in self.evidence}
        if self.status == ControlStatus.IMPLEMENTED:
            if EvidenceKind.AUTOMATED_TEST not in evidence_kinds:
                raise ValueError("implemented controls require automated test evidence")
            if not evidence_kinds.intersection(
                {EvidenceKind.CODE, EvidenceKind.CONFIGURATION}
            ):
                raise ValueError("implemented controls require code or configuration evidence")
        if self.status == ControlStatus.PARTIAL and not self.evidence:
            raise ValueError("partially implemented controls require evidence")
        return self


class ControlRegistryPayload(StrictModel):
    registry_version: str = Field(pattern=r"^\d{4}\.\d{2}\.\d+$")
    controls: list[ControlRecord] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def control_ids_must_be_unique(self) -> Self:
        identifiers = [control.control_id for control in self.controls]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("control IDs must be unique")
        return self


class AssuranceSummary(StrictModel):
    registry_version: str
    registry_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    as_of: date
    valid: bool
    total_controls: int = Field(ge=0)
    applicable_controls: int = Field(ge=0)
    implementation_rate: float = Field(ge=0, le=1)
    status_counts: dict[str, int]
    priority_counts: dict[str, int]
    domain_counts: dict[str, int]
    evidence_count: int = Field(ge=0)
    overdue_control_ids: list[str]


class SimulationRequest(StrictModel):
    scenario_id: str | None = None
    count: int | None = Field(default=None, ge=1, le=50)


class ResponsePreviewRequest(StrictModel):
    event_id: str
    assessment: SecurityAssessment
    event: SecurityEvent | None = None


ConditionScalar = bool | int | float | str


class ScenarioCondition(StrictModel):
    field: str = Field(
        pattern=(
            r"^(user|device|network|resource|auth_context|behavior)\."
            r"[a-z][a-z0-9_]*$|^action$"
        )
    )
    operator: ConditionOperator
    value: ConditionScalar | list[ConditionScalar]
    description: str = Field(min_length=3, max_length=160)

    @model_validator(mode="after")
    def operator_matches_value(self) -> Self:
        is_collection = isinstance(self.value, list)
        if self.operator in {ConditionOperator.IN, ConditionOperator.NOT_IN} and not is_collection:
            raise ValueError("in and not_in conditions require a list value")
        if self.operator not in {ConditionOperator.IN, ConditionOperator.NOT_IN} and is_collection:
            raise ValueError("only in and not_in conditions accept a list value")
        if self.operator in {
            ConditionOperator.GREATER_THAN,
            ConditionOperator.GREATER_THAN_OR_EQUAL,
            ConditionOperator.LESS_THAN,
            ConditionOperator.LESS_THAN_OR_EQUAL,
        } and (is_collection or isinstance(self.value, (bool, str))):
            raise ValueError("ordered comparisons require a numeric value")
        return self


class AttackTechnique(StrictModel):
    technique_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    name: str = Field(min_length=1, max_length=128)
    reference_url: str = Field(
        pattern=r"^https://attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?/$"
    )


class ScenarioSummary(StrictModel):
    scenario_id: str
    name: str
    category: ScenarioCategory
    description: str = Field(min_length=10, max_length=500)
    attack_tactic: str
    attack_techniques: list[AttackTechnique] = Field(default_factory=list, max_length=5)
    observable_signals: list[Annotated[str, Field(min_length=1, max_length=160)]] = Field(
        min_length=1, max_length=20
    )
    detection_conditions: list[ScenarioCondition] = Field(min_length=1, max_length=20)
    detection_logic: Literal["all", "any"] = "all"
    normal_exceptions: list[Annotated[str, Field(min_length=1, max_length=160)]] = Field(
        default_factory=list, max_length=10
    )
    expected_risk: RiskLevel
    expected_action: RecommendedAction

    @model_validator(mode="after")
    def threat_requires_attack_mapping(self) -> Self:
        if self.category == ScenarioCategory.THREAT and not self.attack_techniques:
            raise ValueError("threat scenarios require at least one ATT&CK technique")
        if self.category != ScenarioCategory.THREAT and self.attack_techniques:
            raise ValueError("normal scenarios must not claim an ATT&CK technique")
        return self


class ScenarioMatch(StrictModel):
    scenario_id: str
    name: str
    matched: bool
    coverage: float = Field(ge=0, le=1)
    matched_conditions: list[str]
    unmet_conditions: list[str]


class EventScenarioEvaluation(StrictModel):
    event_id: str
    best_match: str | None
    matches: list[ScenarioMatch]


class EvaluationRequest(StrictModel):
    analyzer: Literal["rule", "openai", "hybrid"] = "rule"
    runs_per_scenario: int = Field(default=1, ge=1, le=10)
    concurrency: int = Field(default=4, ge=1, le=10)


class EvaluationCaseResult(StrictModel):
    event_id: str
    scenario_id: str
    expected_risk: RiskLevel
    actual_risk: RiskLevel | None
    expected_action: RecommendedAction
    actual_action: RecommendedAction | None
    risk_correct: bool
    action_correct: bool
    threat_expected: bool
    threat_detected: bool
    json_valid: bool = True
    latency_ms: float = Field(ge=0)
    error_category: Literal["timeout", "provider", "validation", "runtime"] | None = None


class ScenarioEvaluationSummary(StrictModel):
    scenario_id: str
    total_cases: int = Field(ge=1)
    risk_accuracy: float = Field(ge=0, le=1)
    action_accuracy: float = Field(ge=0, le=1)
    error_count: int = Field(ge=0)
    average_latency_ms: float = Field(ge=0)
    p95_latency_ms: float = Field(ge=0)


class EvaluationTargets(StrictModel):
    risk_accuracy: float = Field(default=0.7, ge=0, le=1)
    action_accuracy: float = Field(default=0.7, ge=0, le=1)
    threat_f1: float = Field(default=0.8, ge=0, le=1)
    json_valid_rate: float = Field(default=0.9, ge=0, le=1)
    maximum_error_rate: float = Field(default=0.05, ge=0, le=1)
    p95_latency_ms: float = Field(default=3000, gt=0)


class EvaluationSummary(StrictModel):
    analyzer: Literal["rule", "openai", "hybrid"]
    total_cases: int = Field(ge=1)
    risk_accuracy: float = Field(ge=0, le=1)
    action_accuracy: float = Field(ge=0, le=1)
    threat_precision: float = Field(ge=0, le=1)
    threat_recall: float = Field(ge=0, le=1)
    threat_f1: float = Field(ge=0, le=1)
    json_valid_rate: float = Field(ge=0, le=1)
    error_count: int = Field(ge=0)
    error_rate: float = Field(ge=0, le=1)
    error_categories: dict[str, int]
    duration_ms: float = Field(ge=0)
    throughput_per_second: float = Field(ge=0)
    average_latency_ms: float = Field(ge=0)
    p50_latency_ms: float = Field(ge=0)
    p95_latency_ms: float = Field(ge=0)
    p99_latency_ms: float = Field(ge=0)
    risk_confusion_matrix: dict[str, dict[str, int]]
    scenario_breakdown: list[ScenarioEvaluationSummary]
    targets: EvaluationTargets = Field(default_factory=EvaluationTargets)
    targets_met: dict[str, bool]
    cases: list[EvaluationCaseResult]
