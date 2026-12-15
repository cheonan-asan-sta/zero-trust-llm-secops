import asyncio
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from time import perf_counter
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi import Path as RoutePath
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from mangum import Mangum
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.analysis_metrics import ANALYSIS_PHASE_DURATION, HYBRID_ANALYSIS_ROUTES
from app.analyzers import HybridAnalyzer, OpenAIAnalyzer, RuleBasedAnalyzer
from app.analyzers.base import Analyzer
from app.analyzers.evidence_agent import EvidenceReviewAgent
from app.analyzers.hybrid import assess_verified_session_policy, capture_hybrid_routing
from app.behavior_context_api import behavior_context_router
from app.config import get_settings
from app.dashboard_api import portal_router
from app.dashboard_api import router as dashboard_router
from app.dashboard_jobs_api import router as dashboard_jobs_router
from app.login_queue_api import confirmed_delivery_reference
from app.login_queue_api import router as login_queue_router
from app.middleware import RequestBodyLimitMiddleware, RequestContextMiddleware
from app.models import (
    AnalysisResult,
    AssuranceSummary,
    AuditResultPage,
    BatchAnalysisRequest,
    BatchAnalysisResult,
    ControlRecord,
    ControlStatus,
    CorrelationPolicy,
    CorrelationRequest,
    CorrelationResult,
    DelayedLoginReview,
    DetectionPipelineResult,
    DetectionQualityReport,
    EvaluationRequest,
    EvaluationSummary,
    EventScenarioEvaluation,
    HybridFallbackReason,
    HybridRoutingFilter,
    IncidentCase,
    IncidentCaseCreateRequest,
    IncidentCaseCreateResult,
    IncidentCaseMetrics,
    IncidentCaseStatus,
    IncidentCaseUpdateRequest,
    IncidentQualityReport,
    IntegrationDeliveryStatus,
    IntegrationDeliveryUpdateRequest,
    IntegrationOutboxMetrics,
    IntegrationOutboxRecord,
    IntegrationReconcileResult,
    MetricsSummary,
    NormalizedSecurityEvent,
    PolicyDecision,
    PublicReplayDataset,
    PublicReplayResult,
    PublicReplaySuiteResult,
    RecommendedAction,
    ResponsePreviewRequest,
    ReviewStatus,
    ReviewUpdateRequest,
    RiskLevel,
    ScenarioSummary,
    SecurityEvent,
    SigmaRuleSummary,
    SimulationRequest,
    VerifiedLoginDetection,
    WordPressLoginReview,
)
from app.native_analysis_models import NativeServiceAnalysisRequest
from app.oidc_logout_api import router as oidc_logout_router
from app.response_api import response_router
from app.scenarios import SCENARIOS, generate_events, get_scenario
from app.security import Principal, Role, require_roles
from app.services.account_takeover import Takeover, detect_verified_login
from app.services.analysis_authority import bind_analysis_authority
from app.services.assurance import get_assurance_registry
from app.services.audit import AuditStore, create_audit_store
from app.services.audit_paging import (
    AuditCursorExpired,
    AuditCursorInvalid,
    AuditPagingUnsupported,
    AuditSnapshotChanged,
    create_audit_pager,
)
from app.services.audit_review_preconditions import (
    parse_review_identity,
    parse_review_if_match,
    require_review_identity,
    require_review_match,
    review_etag,
    review_identity,
)
from app.services.behavior_context import BehaviorContextService
from app.services.behavior_context_store import BehaviorContextStore, ContextStoreUnavailable
from app.services.cached_provider import single_cached_factory
from app.services.cases import (
    ALLOWED_TRANSITIONS,
    CaseConflictError,
    CaseNotFoundError,
    IncidentCaseService,
    InvalidCaseTransitionError,
    create_case_store,
)
from app.services.collection_paging import (
    CollectionPage,
    CollectionPager,
    case_rows,
    read_collection,
)
from app.services.continuous_signals import ContinuousSignalService
from app.services.correlation import get_correlation_engine
from app.services.detection_benchmark import BenchmarkUnavailable, get_detection_benchmark
from app.services.detection_quality import get_detection_quality_service
from app.services.evaluation import run_evaluation
from app.services.evaluation_runtime import EvaluationRuntimeUnavailable, evaluation_runtime
from app.services.execution_analysis_evidence import collect_session_execution_evidence
from app.services.fanout_approvals import FanoutApprovalService
from app.services.federated_audit import AuditQueryUnavailable
from app.services.incident_quality import get_incident_quality_service
from app.services.integration_outbox import (
    IntegrationOutboxService,
    OutboxConflictError,
    OutboxNotDueError,
    OutboxNotFoundError,
    OutboxTerminalStateError,
    create_integration_outbox_store,
)
from app.services.login_delivery import (
    LoginDeliveryBusy,
    LoginDeliveryIdentity,
    lock_login_delivery,
)
from app.services.native_analysis_registry import (
    NativeAnalysisMissing,
    create_native_analysis_registry,
)
from app.services.ocsf import get_ocsf_normalizer
from app.services.policy import (
    enforce_assessment_safety,
    enforce_verified_review_safety,
    response_preview,
)
from app.services.public_detection import PublicSession, evaluate_public_session
from app.services.public_replay import get_public_replay_service
from app.services.remote_session_reviews import (
    REMOTE_REVIEW_NOT_CURRENT,
    RemoteReviewAvailability,
    RemoteReviewFollowup,
    RemoteSessionReviewService,
    followup_analysis_id,
    matches_followup_observation,
)
from app.services.response_actions import ResponseService
from app.services.scenario_evaluator import evaluate_scenarios
from app.services.session_analysis_evidence import (
    LIVE_SESSION_SCOPE,
    VerifiedSessionContext,
    collect_session_evidence,
)
from app.services.settled_io import settled_io
from app.services.sigma import get_sigma_engine
from app.services.signal_inbox import SignalInbox
from app.services.sqlite_audit import AuditReviewConflict, SQLiteAuditStore
from app.services.trusted_signals import (
    LoginEvidenceExpired,
    SignalRejected,
    SignalVerifier,
    eligible_for_delayed_login_review,
)
from app.services.wordpress_login_evidence import evidence_review as wordpress_evidence_review
from app.services.wordpress_login_evidence import local_authority as wordpress_local_authority
from app.services.zero_trust import POLICY_PATH, ZeroTrustOperations
from app.zero_trust_api import install_zero_trust_error_handlers, zero_trust_router
from app.zero_trust_models import (
    LOGIN_EVIDENCE_EXPIRED,
    LoginDeliveryReceipt,
    LoginDeliveryRequest,
    SignedSessionSignal,
    VerifiedLoginAnalysisRequest,
)

settings = get_settings()
static_dir = Path(__file__).parent / "static"


@asynccontextmanager
async def application_lifespan(_app: FastAPI):
    if settings.analyzer_mode in {"openai", "hybrid"}:
        await asyncio.to_thread(import_module, "openai.resources.responses")
        if (
            settings.openai_prompt_mode == "legacy"
            and settings.openai_compact_legacy_output
            and settings.openai_api_key is not None
        ):
            # The key is already present. Construction needs no provider or secret-store request.
            await asyncio.to_thread(get_analyzer)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="합성·공개 이벤트 기반 제로 트러스트 탐지 품질 및 대응 시뮬레이션 API",
    docs_url=None if settings.app_environment == "production" else "/docs",
    redoc_url=None if settings.app_environment == "production" else "/redoc",
    openapi_url=None if settings.app_environment == "production" else "/openapi.json",
    lifespan=application_lifespan,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.api_max_body_bytes)
app.add_middleware(RequestContextMiddleware)
app.mount("/static", StaticFiles(directory=static_dir), name="static")
app.include_router(dashboard_router)
app.include_router(portal_router)
app.include_router(dashboard_jobs_router)
app.include_router(login_queue_router)
app.include_router(oidc_logout_router)
audit_store = create_audit_store(settings)
audit_pager = create_audit_pager(settings)
collection_pager = CollectionPager(lambda: audit_pager._master())
case_store = create_case_store(settings)
integration_outbox_store = create_integration_outbox_store(settings)
integration_outbox_service = IntegrationOutboxService(integration_outbox_store)
case_service = IncidentCaseService(case_store, integration_outbox_service)
assurance_registry = get_assurance_registry()
ocsf_normalizer = get_ocsf_normalizer()
sigma_engine = get_sigma_engine()
correlation_engine = get_correlation_engine()
public_replay_service = get_public_replay_service()
detection_quality_service = get_detection_quality_service()
incident_quality_service = get_incident_quality_service()
analysis_capacity = asyncio.Semaphore(settings.analysis_max_concurrency)
audit_query_capacity = asyncio.Semaphore(settings.audit_query_max_concurrency)
zero_trust_operations = (
    ZeroTrustOperations(
        settings.zero_trust_db_path,
        policy_path=settings.zero_trust_policy_path or POLICY_PATH,
        signal_verifier=SignalVerifier(settings.trusted_signal_sources_path),
    )
    if settings.app_environment != "production"
    else None
)
continuous_signal_service = (
    ContinuousSignalService(
        zero_trust_operations,
        SignalInbox(
            settings.zero_trust_db_path,
            max_pending=settings.signal_inbox_max_pending,
            max_records=settings.signal_inbox_max_records,
            max_attempts=settings.signal_inbox_max_attempts,
            lease_seconds=settings.signal_inbox_lease_seconds,
            retry_seconds=settings.signal_inbox_retry_seconds,
        ),
    )
    if zero_trust_operations
    else None
)
native_analysis_registry = create_native_analysis_registry(zero_trust_operations, settings)
behavior_context_service = (
    BehaviorContextService(
        BehaviorContextStore(
            settings.behavior_context_db_path
            or settings.zero_trust_db_path.with_name(
                settings.zero_trust_db_path.stem + "-behavior-context.sqlite3",
            ),
        ),
        zero_trust_operations,
    )
    if zero_trust_operations
    else None
)
remote_session_reviews = (
    RemoteSessionReviewService(behavior_context_service.store, zero_trust_operations)
    if behavior_context_service else None
)
app.include_router(zero_trust_router(
    zero_trust_operations, continuous_signal_service,
    page_service=lambda: collection_pager, page_slot=lambda: _audit_query_slot(),
    fanout_approvals=FanoutApprovalService(behavior_context_service.store, zero_trust_operations)
    if behavior_context_service else None,
    remote_session_reviews=remote_session_reviews,
))
install_zero_trust_error_handlers(app)
app.include_router(behavior_context_router(behavior_context_service))
response_service = (
    ResponseService(behavior_context_service.store, zero_trust_operations)
    if behavior_context_service
    else None
)
app.include_router(response_router(response_service))

ViewerPrincipal = Annotated[Principal, Depends(require_roles(Role.VIEWER))]
AnalystPrincipal = Annotated[Principal, Depends(require_roles(Role.ANALYST))]
ResponderPrincipal = Annotated[Principal, Depends(require_roles(Role.RESPONDER))]
AdminPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN))]
MetricsPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN, Role.METRICS))]


class AnalysisCapacityExceeded(RuntimeError):
    pass


@app.exception_handler(AuditCursorInvalid)
@app.exception_handler(AuditCursorExpired)
@app.exception_handler(AuditSnapshotChanged)
@app.exception_handler(AuditPagingUnsupported)
async def audit_page_error(_request, error):
    if isinstance(error, AuditPagingUnsupported):
        status, detail = 501, "Paged reads require a local SQLite or JSONL audit backend"
    elif isinstance(error, AuditCursorExpired):
        status, detail = 410, "Audit cursor expired; restart from the first page"
    elif isinstance(error, AuditSnapshotChanged):
        status, detail = 409, "Audit snapshot changed; restart from the first page"
    else:
        status, detail = 400, "Invalid audit cursor or cursor scope"
    return JSONResponse(status_code=status, content={"detail": detail})


@app.exception_handler(AuditQueryUnavailable)
async def audit_query_unavailable(_request, _error):
    return JSONResponse(status_code=503, content={"detail": "Audit records temporarily unavailable"})


@app.exception_handler(AuditReviewConflict)
async def audit_review_conflict(_request, _error):
    return JSONResponse(status_code=409, content={"detail": "Audit review changed; reload current record"})


@single_cached_factory
def get_analyzer() -> Analyzer:
    current = get_settings()
    return build_analyzer(current.analyzer_mode)


@single_cached_factory
def get_evidence_agent() -> EvidenceReviewAgent:
    return EvidenceReviewAgent(get_settings())


def build_analyzer(mode: str) -> Analyzer:
    if mode == "openai":
        return OpenAIAnalyzer(get_settings())
    if mode == "hybrid":
        return HybridAnalyzer(get_settings())
    return RuleBasedAnalyzer()


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "version": settings.app_version,
        "analyzer_mode": settings.analyzer_mode,
        "audit_backend": settings.audit_backend,
        "case_backend": case_store.integrity()["backend"],
        "integration_outbox_backend": integration_outbox_store.integrity()["backend"],
        "auth_mode": settings.auth_mode,
        "environment": settings.app_environment,
    }


@app.get("/health/live")
def liveness() -> dict:
    return {"status": "ok"}


@app.get("/health/ready")
async def readiness() -> Response:
    async with _audit_query_slot():
        store = audit_store
        response = await settled_io(_readiness_snapshot)
        if audit_store is not store:
            raise AuditQueryUnavailable("audit serving store changed")
        return response


def _readiness_snapshot() -> Response:
    zero_trust_integrity = (
        zero_trust_operations.integrity()
        if zero_trust_operations
        else {"ok": True, "enabled": False}
    )
    inbox_integrity = (
        continuous_signal_service.inbox.integrity()
        if continuous_signal_service
        else {"ok": True, "enabled": False}
    )
    context_integrity = (
        behavior_context_service.readiness()
        if behavior_context_service
        else {"ok": True, "enabled": False}
    )
    integrity = (audit_store.writer_integrity() if isinstance(audit_store, AuditStore)
                 else audit_store.integrity())
    audit_paging_integrity = audit_pager.readiness()
    case_integrity = case_store.integrity()
    outbox_integrity = integration_outbox_store.integrity()
    assurance = assurance_registry.summary()
    quality = (
        detection_quality_service.evaluate("readiness")
        if public_replay_service.valid and sigma_engine.valid
        else None
    )
    incident_quality = (
        incident_quality_service.evaluate("readiness")
        if public_replay_service.valid and sigma_engine.valid
        else None
    )
    ready = (
        integrity["ok"]
        and audit_paging_integrity["ok"]
        and zero_trust_integrity["ok"]
        and inbox_integrity["ok"]
        and context_integrity["ok"]
        and case_integrity["ok"]
        and outbox_integrity["ok"]
        and assurance.valid
        and sigma_engine.valid
        and public_replay_service.valid
        and quality is not None
        and quality.gate_passed
        and incident_quality is not None
        and incident_quality.gate_passed
    )
    payload = {
        "status": "ready" if ready else "degraded",
        "signal_inbox": inbox_integrity,
        "behavior_context": context_integrity,
        "audit": integrity,
        "audit_paging": audit_paging_integrity,
        "case_management": {
            **case_integrity,
            "valid": case_integrity["ok"],
            "lifecycle": [status.value for status in IncidentCaseStatus],
            "response_mode": "simulation",
            "allowed_transition_count": sum(len(values) for values in ALLOWED_TRANSITIONS.values()),
        },
        "integration_outbox": {
            **outbox_integrity,
            "valid": outbox_integrity["ok"],
            "format": "CloudEvents 1.0",
            "data_schema": "OCSF 1.9.0 Incident Finding",
            "external_delivery_enabled": False,
        },
        "zero_trust_operations": zero_trust_integrity,
        "assurance": {
            "valid": assurance.valid,
            "registry_version": assurance.registry_version,
            "registry_digest_sha256": assurance.registry_digest_sha256,
            "total_controls": assurance.total_controls,
            "overdue_control_count": len(assurance.overdue_control_ids),
        },
        "normalization": {
            "valid": True,
            "schema": "OCSF",
            "schema_version": ocsf_normalizer.schema_version,
            "transformer_version": ocsf_normalizer.transformer_version,
            "mapping_digest_sha256": ocsf_normalizer.mapping_digest_sha256,
        },
        "detection": {
            "valid": sigma_engine.valid,
            "specification": "Sigma",
            "specification_version": "2.1.0",
            "loaded_rule_count": len(sigma_engine.summaries()),
            "approved_rule_count": len(sigma_engine.approved_rules),
            "ruleset_digest_sha256": sigma_engine.ruleset_digest_sha256,
            "validation_issue_count": len(sigma_engine.validation_issues),
        },
        "correlation": {
            "valid": True,
            "version": correlation_engine.version,
            "output_class": "OCSF Incident Finding",
            "output_class_uid": 2005,
            "windows_minutes": [5, 30, 1440],
            "entity_graph_enabled": True,
        },
        "public_replay": {
            "valid": public_replay_service.valid,
            "version": public_replay_service.version,
            "dataset_count": len(public_replay_service.datasets()),
            "manifest_digest_sha256": public_replay_service.manifest_digest_sha256,
            "validation_issue_count": len(public_replay_service.validation_issues),
        },
        "detection_quality": {
            "valid": quality is not None and quality.gate_passed,
            "version": detection_quality_service.version,
            "precision": quality.precision if quality else None,
            "recall": quality.recall if quality else None,
            "f1": quality.f1 if quality else None,
            "false_positive_rate": quality.false_positive_rate if quality else None,
            "parse_success_rate": quality.parse_success_rate if quality else None,
            "mapping_completeness": quality.mapping_completeness if quality else None,
            "rule_coverage_rate": quality.rule_coverage_rate if quality else None,
            "evaluation_fingerprint_sha256": (
                quality.evaluation_fingerprint_sha256 if quality else None
            ),
        },
        "incident_quality": {
            "valid": incident_quality is not None and incident_quality.gate_passed,
            "version": incident_quality_service.version,
            "positive_dataset_support": (
                incident_quality.positive_dataset_support if incident_quality else None
            ),
            "negative_dataset_support": (
                incident_quality.negative_dataset_support if incident_quality else None
            ),
            "precision": incident_quality.precision if incident_quality else None,
            "recall": incident_quality.recall if incident_quality else None,
            "f1": incident_quality.f1 if incident_quality else None,
            "false_positive_rate": (
                incident_quality.false_positive_rate if incident_quality else None
            ),
            "window_accuracy": (incident_quality.window_accuracy if incident_quality else None),
            "graph_structure_accuracy": (
                incident_quality.graph_structure_accuracy if incident_quality else None
            ),
            "deduplication_accuracy": (
                incident_quality.deduplication_accuracy if incident_quality else None
            ),
            "evaluation_fingerprint_sha256": (
                incident_quality.evaluation_fingerprint_sha256 if incident_quality else None
            ),
        },
    }
    return JSONResponse(payload, status_code=200 if ready else 503)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(static_dir / "index.html")


@app.get("/scenarios", response_model=list[ScenarioSummary])
def scenarios(_: ViewerPrincipal) -> list[ScenarioSummary]:
    return SCENARIOS


@app.get("/scenarios/{scenario_id}", response_model=ScenarioSummary)
def scenario(scenario_id: str, _: ViewerPrincipal) -> ScenarioSummary:
    try:
        return get_scenario(scenario_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {exc.args[0]}") from exc


@app.post("/events/simulate", response_model=list[SecurityEvent])
def simulate(request: SimulationRequest, _: AnalystPrincipal) -> list[SecurityEvent]:
    try:
        return generate_events(request.scenario_id, request.count)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {exc.args[0]}") from exc


@app.post("/events/normalize", response_model=NormalizedSecurityEvent)
def normalize_event(event: SecurityEvent, _: AnalystPrincipal) -> NormalizedSecurityEvent:
    return ocsf_normalizer.normalize(event)


@app.post("/detections/evaluate", response_model=DetectionPipelineResult)
def evaluate_detections(event: SecurityEvent, _: AnalystPrincipal) -> DetectionPipelineResult:
    normalized = ocsf_normalizer.normalize(event)
    return DetectionPipelineResult(
        normalized=normalized,
        detection=sigma_engine.evaluate(normalized),
    )


@app.get("/detections/rules", response_model=list[SigmaRuleSummary])
def detection_rules(_: ViewerPrincipal) -> list[SigmaRuleSummary]:
    return sigma_engine.summaries()


@app.post("/detections/public/evaluate")
def evaluate_public_behavior(session: PublicSession, _: AnalystPrincipal) -> dict:
    """Return reference detections; public observations cannot authorize access changes."""
    return evaluate_public_session(session)


@app.post("/incidents/correlate", response_model=CorrelationResult)
def correlate_incidents(
    request: CorrelationRequest,
    principal: AnalystPrincipal,
) -> CorrelationResult:
    return _correlate(request.events, request.policy, principal.tenant_id)


def _correlate(
    events: list[SecurityEvent],
    policy: CorrelationPolicy,
    tenant_id: str,
) -> CorrelationResult:
    pipelines = []
    for event in events:
        normalized = ocsf_normalizer.normalize(event)
        pipelines.append(
            DetectionPipelineResult(
                normalized=normalized,
                detection=sigma_engine.evaluate(normalized),
            )
        )
    return correlation_engine.correlate(pipelines, tenant_id, policy)


@app.post("/cases/from-events", response_model=IncidentCaseCreateResult)
async def create_cases_from_events(
    request: IncidentCaseCreateRequest,
    principal: AnalystPrincipal,
) -> IncidentCaseCreateResult:
    correlation = _correlate(request.events, request.policy, principal.tenant_id)
    try:
        cases, created_count, reused_count = await case_service.create_from_correlation(
            correlation,
            principal.tenant_id,
            principal.subject,
            request.note,
        )
    except CaseConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return IncidentCaseCreateResult(
        correlation=correlation,
        created_case_count=created_count,
        reused_case_count=reused_count,
        cases=cases,
    )


@app.get("/cases/metrics", response_model=IncidentCaseMetrics)
def case_metrics(principal: ViewerPrincipal) -> IncidentCaseMetrics:
    return case_store.metrics(principal.tenant_id)


@app.get("/cases", response_model=list[IncidentCase])
def recent_cases(
    principal: ViewerPrincipal,
    limit: int = 20,
    status: IncidentCaseStatus | None = None,
) -> list[IncidentCase]:
    safe_limit = min(max(limit, 1), 100)
    return case_store.recent(safe_limit, principal.tenant_id, status)


@app.get("/case-pages", response_model=CollectionPage[IncidentCase])
async def paged_cases(
    request: Request, principal: ViewerPrincipal,
    limit: Annotated[int, Query(ge=1, le=100)] = 12,
    cursor: Annotated[str | None, Query(min_length=1, max_length=2048, pattern=r"^[A-Za-z0-9_-]+$")] = None,
    status: IncidentCaseStatus | None = None,
):
    store = case_store
    source_path = getattr(store, "_path", None)
    def load():
        rows = case_rows(store, principal.tenant_id)
        return [row for row in rows if status is None or row.status == status]
    async with _audit_query_slot():
        return await read_collection(
            request, principal, collection_pager, load,
            ["cases", str(source_path)], lambda: case_store is store and getattr(store, "_path", None) == source_path,
            limit=limit, cursor=cursor, filters={"status": status},
        )


@app.get("/cases/{case_id}", response_model=IncidentCase)
def case_detail(case_id: str, principal: ViewerPrincipal) -> IncidentCase:
    record = case_store.get(case_id, principal.tenant_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return record


def install_local_gateway_case_review(review):
    """Optional local startup hook. Existing deployments and case decisions stay unchanged."""
    from scripts.f1_lab.web_gateway_case_api import install
    install(app, review, lambda: case_store)


@app.patch("/cases/{case_id}", response_model=IncidentCase)
async def update_case(
    case_id: str,
    request: IncidentCaseUpdateRequest,
    principal: ResponderPrincipal,
) -> IncidentCase:
    try:
        return await case_service.transition(
            case_id,
            principal.tenant_id,
            principal.subject,
            request,
        )
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Case not found") from exc
    except (CaseConflictError, InvalidCaseTransitionError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/integrations/outbox/metrics", response_model=IntegrationOutboxMetrics)
def integration_outbox_metrics(principal: ViewerPrincipal) -> IntegrationOutboxMetrics:
    return integration_outbox_store.metrics(principal.tenant_id)


@app.get("/integrations/outbox", response_model=list[IntegrationOutboxRecord])
def recent_integration_events(
    principal: ViewerPrincipal,
    limit: int = 20,
    status: IntegrationDeliveryStatus | None = None,
    due_only: bool = False,
) -> list[IntegrationOutboxRecord]:
    safe_limit = min(max(limit, 1), 100)
    records = integration_outbox_store.recent(100, principal.tenant_id, status)
    if due_only:
        now = datetime.now(UTC)
        records = [
            record
            for record in records
            if record.status
            in {
                IntegrationDeliveryStatus.PENDING,
                IntegrationDeliveryStatus.RETRY_SCHEDULED,
            }
            and record.next_attempt_at is not None
            and record.next_attempt_at <= now
        ]
    return records[:safe_limit]


@app.post("/integrations/outbox/reconcile", response_model=IntegrationReconcileResult)
async def reconcile_integration_outbox(
    principal: AdminPrincipal,
) -> IntegrationReconcileResult:
    cases = case_store.recent(10000, principal.tenant_id)
    try:
        created, reused = await integration_outbox_service.reconcile_cases(cases)
    except (OutboxConflictError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return IntegrationReconcileResult(
        scanned_case_count=len(cases),
        created_event_count=created,
        reused_event_count=reused,
    )


@app.get("/integrations/outbox/{event_id}", response_model=IntegrationOutboxRecord)
def integration_event_detail(
    event_id: str,
    principal: ViewerPrincipal,
) -> IntegrationOutboxRecord:
    record = integration_outbox_store.get(event_id, principal.tenant_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Integration event not found")
    return record


@app.post(
    "/integrations/outbox/{event_id}/attempt",
    response_model=IntegrationOutboxRecord,
)
async def record_integration_attempt(
    event_id: str,
    request: IntegrationDeliveryUpdateRequest,
    principal: ResponderPrincipal,
) -> IntegrationOutboxRecord:
    try:
        return await integration_outbox_service.record_attempt(
            event_id,
            principal.tenant_id,
            principal.subject,
            request,
        )
    except OutboxNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Integration event not found") from exc
    except (OutboxConflictError, OutboxNotDueError, OutboxTerminalStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/replay/public/datasets", response_model=list[PublicReplayDataset])
def public_replay_datasets(_: ViewerPrincipal) -> list[PublicReplayDataset]:
    return public_replay_service.datasets()


@app.post("/replay/public/run", response_model=PublicReplaySuiteResult)
def run_public_replay(principal: AnalystPrincipal) -> PublicReplaySuiteResult:
    if not public_replay_service.valid:
        raise HTTPException(status_code=503, detail="Public replay fixtures failed validation")
    return public_replay_service.run_all(principal.tenant_id)


@app.post("/replay/public/{dataset_id}", response_model=PublicReplayResult)
def run_public_replay_dataset(
    dataset_id: str,
    principal: AnalystPrincipal,
) -> PublicReplayResult:
    if not public_replay_service.valid:
        raise HTTPException(status_code=503, detail="Public replay fixtures failed validation")
    try:
        return public_replay_service.run_dataset(dataset_id, principal.tenant_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Public replay dataset not found") from exc


@app.get("/evaluation/detection-quality", response_model=DetectionQualityReport)
def detection_quality(principal: ViewerPrincipal) -> DetectionQualityReport:
    if not public_replay_service.valid or not sigma_engine.valid:
        raise HTTPException(status_code=503, detail="Detection quality inputs failed validation")
    return detection_quality_service.evaluate(principal.tenant_id)


@app.get("/evaluation/incident-quality", response_model=IncidentQualityReport)
def incident_quality(principal: ViewerPrincipal) -> IncidentQualityReport:
    if not public_replay_service.valid or not sigma_engine.valid:
        raise HTTPException(status_code=503, detail="Incident quality inputs failed validation")
    return incident_quality_service.evaluate(principal.tenant_id)


@app.get("/evaluation/detection-benchmark")
def detection_benchmark(
    _: ViewerPrincipal,
    split: Literal["development", "holdout"] = "holdout",
) -> dict:
    try:
        return get_detection_benchmark().evaluate(split)
    except BenchmarkUnavailable as exc:
        raise HTTPException(
            status_code=503, detail="Detection benchmark inputs failed validation"
        ) from exc


@app.post("/scenarios/evaluate", response_model=EventScenarioEvaluation)
def evaluate_event_scenarios(
    event: SecurityEvent,
    _: AnalystPrincipal,
) -> EventScenarioEvaluation:
    return evaluate_scenarios(event, SCENARIOS)


@app.post("/analysis", response_model=AnalysisResult)
async def analyze(
    event: SecurityEvent,
    request: Request,
    principal: AnalystPrincipal,
) -> AnalysisResult:
    analyzer = await _load_analysis_provider(request, principal, get_analyzer)

    try:
        return await _analyze_event(
            event, analyzer, principal, request.state.request_id,
            caller_authority_check=getattr(request.state, "authentication_revalidator", None),
        )
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            status_code=429,
            detail="Analysis capacity is temporarily exhausted",
            headers={"Retry-After": "1"},
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Analysis provider failed") from exc


@app.post("/analysis/verified-login", response_model=AnalysisResult)
async def analyze_verified_login(
    body: VerifiedLoginAnalysisRequest, request: Request, principal: AnalystPrincipal,
    report_expiry: bool = False,
) -> AnalysisResult:
    if principal.auth_method not in {"api_key", "oidc"}:
        raise HTTPException(401, "Authenticated analyst required for verified login evidence")
    persistence_started = False

    def mark_persistence_started():
        nonlocal persistence_started
        persistence_started = True

    try:
        async with _analysis_slot():
            return await _analyze_verified_login_in_slot(
                body, request, principal, before_persist=mark_persistence_started,
            )
    except LoginEvidenceExpired as exc:
        if report_expiry and not persistence_started:
            raise HTTPException(410, LOGIN_EVIDENCE_EXPIRED) from exc
        raise
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc


async def _login_evidence_guard(body, request, principal, *, delayed_at=None):
    caller_check = getattr(request.state, "authentication_revalidator", None)
    verifier = SignalVerifier(get_settings().trusted_signal_sources_path)

    def source_digest():
        if caller_check is not None:
            caller_check()
        if get_settings().trusted_signal_sources_path != verifier.registry_path:
            raise SignalRejected("verified login registry changed")
        now = datetime.now(UTC)
        if delayed_at is not None:
            return verifier.verify_delayed_login_review(body.evidence, body.event, principal, now, received_at=delayed_at)
        return verifier.verify_login_evidence(body.evidence, body.event, principal, now)

    digest = await settled_io(source_digest)

    def check_evidence():
        if source_digest() != digest:
            raise SignalRejected("verified login source changed")

    return digest, check_evidence


async def _analyze_verified_login_in_slot(body, request, principal, *, before_persist=None, delivery=None):
    digest, check_evidence = await _login_evidence_guard(body, request, principal)
    finding = detect_verified_login(body.event, body.evidence, digest)
    return await _analyze_event_in_slot(
        body.event, RuleBasedAnalyzer(), principal, request.state.request_id,
        caller_authority_check=check_evidence, verified_login_detection=finding,
        before_persist=before_persist, login_delivery=delivery,
    )


@app.post("/analysis/login-delivery", response_model=LoginDeliveryReceipt)
async def deliver_login(body: LoginDeliveryRequest, request: Request, principal: AnalystPrincipal):
    if principal.auth_method not in {"api_key", "oidc"} or (
        body.tenant_id != principal.tenant_id or body.collector_subject != principal.subject
    ):
        raise HTTPException(403, "Login delivery identity mismatch")
    store = audit_store
    if not isinstance(store, SQLiteAuditStore):
        raise HTTPException(503, "Login delivery requires a SQLite audit store")
    identity = LoginDeliveryIdentity.from_request(body)
    caller_check = getattr(request.state, "authentication_revalidator", None)

    def assert_audit():
        if audit_store is not store:
            raise AuditQueryUnavailable("login delivery audit authority changed")

    async def recorded():
        await _analysis_caller_boundary(principal, caller_check)
        assert_audit()
        result = await settled_io(store.login_delivery, identity.analysis_id)
        await _analysis_caller_boundary(principal, caller_check)
        assert_audit()
        if result is not None and (
            result.login_delivery_sha256 != identity.payload_sha256
            or result.event_id != body.event.event_id
            or result.actor_id != principal.subject or result.tenant_id != principal.tenant_id
        ):
            raise HTTPException(409, "Login delivery conflicts with committed event")
        return result

    def receipt(result, *, duplicate):
        assert_audit()
        if result.wordpress_login_review is not None:
            state = result.wordpress_login_review.evidence_state
        elif result.verified_login_detection is not None:
            state = "verified"
        else:
            state = "missing" if body.evidence is None else "expired"
        return LoginDeliveryReceipt(result=result, evidence_state=state, duplicate=duplicate)

    async def process_delivery():
        authority = None
        if body.wordpress:
            authority = await settled_io(wordpress_local_authority, get_settings(), principal, datetime.now(UTC))
        existing = await recorded()
        if existing is not None:
            return receipt(existing, duplicate=True)
        try:
            if authority is not None:
                review = wordpress_evidence_review(body.wordpress_evidence, body.event, authority, datetime.now(UTC))

                def check_wordpress():
                    if caller_check is not None:
                        caller_check()
                    current = wordpress_local_authority(get_settings(), principal, datetime.now(UTC))
                    if current[2] != authority[2]:
                        raise SignalRejected("WordPress login collector authority changed")

                result = await _analyze_event_in_slot(
                    body.event, RuleBasedAnalyzer(), principal, request.state.request_id,
                    caller_authority_check=check_wordpress, login_delivery=identity,
                    before_persist=assert_audit, wordpress_login_review=review,
                )
                return receipt(result, duplicate=False)
            delayed_review = None
            authority_guard = caller_check
            if body.evidence is not None:
                try:
                    result = await _analyze_verified_login_in_slot(
                        body, request, principal, delivery=identity, before_persist=assert_audit,
                    )
                except LoginEvidenceExpired:
                    # An expiry after committing is a historical success, not a second analysis.
                    existing = await recorded()
                    if existing is not None:
                        return receipt(existing, duplicate=True)
                    received_at = datetime.now(UTC)
                    if eligible_for_delayed_login_review(body.evidence, body.event, received_at):
                        digest, authority_guard = await _login_evidence_guard(
                            body, request, principal, delayed_at=received_at,
                        )
                        delayed_review = DelayedLoginReview(
                            source_id=body.evidence.source_id, source_digest_sha256=digest,
                            observed_at=body.evidence.issued_at, evidence_expired_at=body.evidence.expires_at,
                        )
                else:
                    return receipt(result, duplicate=False)
            analyzer = await _load_analysis_provider_in_slot(request, principal, get_analyzer)
            result = await _analyze_event_in_slot(
                body.event, analyzer, principal, request.state.request_id,
                caller_authority_check=authority_guard, login_delivery=identity, before_persist=assert_audit,
                delayed_login_review=delayed_review,
            )
        except AuditReviewConflict:
            # SQLite arbitrates same-ID writes from independent workers.
            existing = await recorded()
            if existing is None:
                raise
            return receipt(existing, duplicate=True)
        return receipt(result, duplicate=False)
    try:
        async with _analysis_slot():
            with lock_login_delivery(store.path, identity.analysis_id):
                return await process_delivery()
    except (AnalysisCapacityExceeded, LoginDeliveryBusy) as exc:
        raise HTTPException(429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}) from exc
    except OSError as exc:
        raise AuditQueryUnavailable("login delivery unavailable") from exc


@app.post("/analysis/batch", response_model=BatchAnalysisResult)
async def analyze_batch(
    batch_request: BatchAnalysisRequest,
    request: Request,
    principal: AnalystPrincipal,
) -> BatchAnalysisResult:
    analyzer = await _load_analysis_provider(request, principal, get_analyzer)

    semaphore = asyncio.Semaphore(3)

    async def analyze_with_limit(event: SecurityEvent) -> AnalysisResult:
        async with semaphore:
            return await _analyze_event(
                event, analyzer, principal, request.state.request_id,
                caller_authority_check=getattr(request.state, "authentication_revalidator", None),
            )

    try:
        tasks = [asyncio.create_task(analyze_with_limit(event)) for event in batch_request.events]
        try:
            results = await asyncio.gather(*tasks)
            async with _analysis_slot():
                await _analysis_caller_boundary(
                    principal, getattr(request.state, "authentication_revalidator", None)
                )
        except BaseException:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            status_code=429,
            detail="Analysis capacity is temporarily exhausted",
            headers={"Retry-After": "1"},
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Batch analysis provider failed") from exc
    return BatchAnalysisResult(
        analyzer=analyzer.name,
        requested=len(batch_request.events),
        completed=len(results),
        results=results,
    )


def _bound_verification_context(
    signal, principal, behavior_capture_id, caller_authority_check=None
):
    operations = zero_trust_operations
    captures = behavior_context_service
    reviews = remote_session_reviews
    if operations is None:
        raise HTTPException(404, "Local verified-session analysis is disabled in production")

    def assert_serving_stores():
        if zero_trust_operations is not operations or (
            behavior_capture_id is not None and behavior_context_service is not captures
        ) or (
            signal.event.action == "REMOTE_ACCESS" and remote_session_reviews is not reviews
        ):
            raise SignalRejected("verified analysis serving stores changed")

    # Verification errors are handled by existing signal/session handlers; never call the LLM.
    def collect_context():
        assert_serving_stores()
        if caller_authority_check is not None:
            caller_authority_check()
        if behavior_capture_id is not None:
            collected = collect_session_execution_evidence(
                operations,
                captures,
                signal,
                principal,
                behavior_capture_id,
            )
        else:
            collected = collect_session_evidence(operations, signal, principal)
        if behavior_capture_id is None and reviews is not None and reviews.operations is operations:
            try:
                collected = reviews.attach(collected, signal, principal)
            except ContextStoreUnavailable:
                # Keep the signed policy evidence without asserting an unavailable review.
                pass
        assert_serving_stores()
        return collected

    context = collect_context()

    def verify_current_context():
        fresh = collect_context()
        before, after = context.for_event(signal.event), fresh.for_event(signal.event)
        before.pop("collected_at")
        after.pop("collected_at")
        if before != after:
            raise ValueError("verified session context changed during analysis")

    context = replace(context, verify_current=verify_current_context)
    return context


@app.post("/analysis/verified-session/review-status", response_model=RemoteReviewAvailability)
def remote_session_review_status(
    signal: SignedSessionSignal, request: Request, principal: AnalystPrincipal,
) -> RemoteReviewAvailability:
    operations = zero_trust_operations
    reviews = remote_session_reviews
    if operations is None or signal.event.action != "REMOTE_ACCESS":
        raise HTTPException(404, "Remote session review status is unavailable")
    check_caller = getattr(request.state, "authentication_revalidator", None)
    if check_caller is None or principal.auth_method not in {"api_key", "oidc"}:
        raise HTTPException(401, "Authenticated analyst required")
    check_caller()
    context = collect_session_evidence(operations, signal, principal)
    status = "unavailable"
    if reviews is not None and reviews.operations is operations:
        try:
            status = reviews.status(context, signal, principal)
        except ContextStoreUnavailable:
            pass
    if zero_trust_operations is not operations or remote_session_reviews is not reviews:
        raise SignalRejected("verified analysis serving stores changed")
    check_caller()
    return RemoteReviewAvailability(status=status)


@app.post("/analysis/verified-session", response_model=AnalysisResult)
async def analyze_verified_session(
    signal: SignedSessionSignal,
    request: Request,
    principal: AnalystPrincipal,
    behavior_capture_id: Annotated[
        str | None, Query(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    ] = None,
    followup_of: Annotated[str | None, Query(pattern=r"^[a-f0-9]{32}$")] = None,
) -> AnalysisResult:
    try:
        async with _analysis_slot():
            if followup_of is not None:
                if behavior_capture_id is not None or signal.event.action != "REMOTE_ACCESS":
                    raise HTTPException(422, "Follow-up requires a signed remote access without execution evidence")
                return await _follow_up_verified_remote_session(signal, request, principal, followup_of)
            return await _analyze_verified_session_in_slot(
                signal, request, principal, behavior_capture_id
            )
    except (AnalysisCapacityExceeded, LoginDeliveryBusy) as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc


async def _follow_up_verified_remote_session(signal, request, principal, followup_of):
    caller_check = getattr(request.state, "authentication_revalidator", None)
    if caller_check is None or principal.auth_method not in {"api_key", "oidc"}:
        raise HTTPException(401, "Authenticated analyst required")
    store = audit_store
    if not isinstance(store, (AuditStore, SQLiteAuditStore)):
        raise HTTPException(503, "Remote review follow-up requires a local audit store")
    context = await settled_io(_bound_verification_context, signal, principal, None, caller_check)
    facts = context.for_event(signal.event)
    if "remote_review" not in facts:
        raise HTTPException(409, REMOTE_REVIEW_NOT_CURRENT)
    analysis_id = followup_analysis_id(signal, principal, facts)

    def assert_audit_store():
        if audit_store is not store:
            raise AuditQueryUnavailable("remote review audit authority changed")

    try:
        with lock_login_delivery(store.path, analysis_id):
            await _analysis_audit_boundary(store)
            rows = await settled_io(store.recorded_analyses, {followup_of, analysis_id})
            original = rows.get(followup_of)
            if (
                not matches_followup_observation(original, signal, principal, facts)
                or "remote_review" in original.verification_context
            ):
                raise HTTPException(404, "Initial analysis for this remote observation is unavailable")
            cached = rows.get(analysis_id)
            if cached is not None:
                if (
                    not matches_followup_observation(cached, signal, principal, facts)
                    or cached.remote_review_followup_of is None
                    or cached.verification_context["session"] != facts["session"]
                    or cached.verification_context.get("remote_review") != facts["remote_review"]
                ):
                    raise HTTPException(409, REMOTE_REVIEW_NOT_CURRENT)
                await _analysis_audit_boundary(store, cached)
            await context.revalidate(signal.event)
            await _analysis_caller_boundary(principal, caller_check)
            assert_audit_store()
            if cached is not None:
                return cached
            return await _analyze_verified_session_in_slot(
                signal, request, principal, None, context=context,
                remote_followup=RemoteReviewFollowup(analysis_id, followup_of),
                before_persist=assert_audit_store,
            )
    except OSError as exc:
        raise AuditQueryUnavailable("remote review follow-up unavailable") from exc


async def _analyze_verified_session_in_slot(
    signal: SignedSessionSignal, request: Request, principal: Principal, behavior_capture_id: str | None,
    *, context: VerifiedSessionContext | None = None, remote_followup: RemoteReviewFollowup | None = None,
    before_persist: Callable[[], None] | None = None,
) -> AnalysisResult:
    operations = zero_trust_operations
    if context is None:
        context = await settled_io(
            _bound_verification_context,
            signal,
            principal,
            behavior_capture_id,
            getattr(request.state, "authentication_revalidator", None),
        )
    if zero_trust_operations is not operations:
        raise SignalRejected("verified analysis serving stores changed")
    analyzer = await _load_analysis_provider_in_slot(
        request, principal, get_analyzer, "Verified-session analysis provider is not configured"
    )
    rule_only = isinstance(analyzer, RuleBasedAnalyzer)
    if not rule_only and (
        get_settings().openai_prompt_mode != "grounded"
        or not callable(getattr(analyzer, "analyze_with_evidence", None))
    ):
        raise HTTPException(
            503, "Configure grounded OpenAI or hybrid analysis for verified sessions"
        )

    class BoundSessionAnalyzer:
        name = analyzer.name

        async def analyze(self, event):
            if rule_only:
                result = assess_verified_session_policy(
                    event, context.for_event(event), analyzer.assess(event)
                )
            else:
                result = await analyzer.analyze_with_evidence(event, context)
            # Source/key withdrawal, policy changes or revocation during a paid call
            # must not publish a result as if the original snapshot were still current.
            await context.revalidate(event)
            return result

    try:
        return await _analyze_event_in_slot(
            signal.event,
            BoundSessionAnalyzer(),
            principal,
            request.state.request_id,
            verification_context=context,
            remote_followup=remote_followup,
            before_persist=before_persist,
        )
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc
    except Exception as exc:
        # Provider failures and expiring snapshots do not yield a successful analysis.
        raise HTTPException(502, "Verified-session analysis could not be completed") from exc


@app.post("/analysis/native-service", response_model=AnalysisResult)
async def analyze_native_service(
    selection: NativeServiceAnalysisRequest, request: Request, principal: AnalystPrincipal,
) -> AnalysisResult:
    try:
        async with _analysis_slot():
            return await _analyze_native_service_in_slot(selection, request, principal)
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc


async def _analyze_native_service_in_slot(
    selection: NativeServiceAnalysisRequest, request: Request, principal: AnalystPrincipal,
) -> AnalysisResult:
    """Analyze only an execution published by the trusted, process-local collector."""
    if zero_trust_operations is None or get_settings().app_environment == "production":
        raise HTTPException(404, "Local native service analysis is disabled in production")
    registry = native_analysis_registry
    if registry is None or registry.operations is not zero_trust_operations:
        raise HTTPException(503, "Native service analysis publisher is not configured")
    try:
        signal, context = await settled_io(
            registry.resolve,
            selection.execution_ref, principal,
            caller_authority_check=getattr(request.state, "authentication_revalidator", None),
        )
    except NativeAnalysisMissing as exc:
        raise HTTPException(404, "Native execution reference unavailable") from exc
    collected = context

    def assert_serving_stores():
        if native_analysis_registry is not registry or zero_trust_operations is not registry.operations:
            raise SignalRejected("native analysis serving stores changed")

    def verify_serving_context():
        assert_serving_stores()
        collected.verify_current()
        assert_serving_stores()

    context = replace(context, verify_current=verify_serving_context)
    analyzer = await _load_analysis_provider_in_slot(
        request, principal, get_analyzer, "Native service analysis provider is not configured"
    )
    if get_settings().openai_prompt_mode != "grounded" or not callable(
        getattr(analyzer, "analyze_with_evidence", None)
    ):
        raise HTTPException(503, "Configure grounded OpenAI or hybrid native analysis")

    class BoundNativeAnalyzer:
        name = analyzer.name

        async def analyze(self, event):
            # Queueing and inference can outlive or withdraw any supporting authority.
            await context.revalidate(event)
            result = await analyzer.analyze_with_evidence(event, context)
            await context.revalidate(event)
            return result

    try:
        return await _analyze_event_in_slot(
            signal.event, BoundNativeAnalyzer(), principal, request.state.request_id,
            verification_context=context,
        )
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc
    except Exception as exc:
        raise HTTPException(502, "Native service analysis could not be completed") from exc


@app.post("/analysis/evidence-review", response_model=AnalysisResult)
async def analyze_evidence_review(
    signal: SignedSessionSignal,
    request: Request,
    principal: AnalystPrincipal,
    behavior_capture_id: Annotated[
        str | None, Query(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    ] = None,
) -> AnalysisResult:
    try:
        async with _analysis_slot():
            return await _analyze_evidence_review_in_slot(
                signal, request, principal, behavior_capture_id
            )
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc


async def _analyze_evidence_review_in_slot(
    signal: SignedSessionSignal, request: Request, principal: Principal, behavior_capture_id: str | None,
) -> AnalysisResult:
    current = get_settings()
    if zero_trust_operations is None:
        raise HTTPException(404, "Local evidence review is disabled in production")
    if not (
        current.openai_evidence_agent_enabled
        and current.openai_prompt_mode == "grounded"
        and current.analyzer_mode in {"openai", "hybrid"}
    ):
        raise HTTPException(503, "Enable grounded OpenAI evidence review explicitly")
    operations = zero_trust_operations
    context = await settled_io(
        _bound_verification_context,
        signal,
        principal,
        behavior_capture_id,
        getattr(request.state, "authentication_revalidator", None),
    )
    if zero_trust_operations is not operations:
        raise SignalRejected("verified analysis serving stores changed")
    agent = await _load_analysis_provider_in_slot(
        request, principal, get_evidence_agent, "Evidence review provider is not configured"
    )

    def history_getter():
        if zero_trust_operations is not operations:
            raise SignalRejected("verified analysis serving stores changed")
        history, _ = operations.analysis_history(signal.session_id, principal)
        if zero_trust_operations is not operations:
            raise SignalRejected("verified analysis serving stores changed")
        return {
            "decisions": [
                entry.model_dump(
                    mode="json",
                    include={
                        "version",
                        "evaluated_at",
                        "decision",
                        "status",
                        "reason_codes",
                        "signal_trust",
                        "enforcement_mode",
                    },
                )
                for entry in history[-8:]
            ],
            "truncated": len(history) > 8,
            "total_records": len(history),
            "meaning": "Verified server decision history, not independent proof of human identity or compromise",
        }

    class BoundAgent:
        name = "hybrid" if current.analyzer_mode == "hybrid" else "openai"
        result_context = context
        trace = None

        async def analyze(self, event):
            assessment, self.result_context, self.trace = await asyncio.wait_for(
                agent.review(event, context, history_getter),
                timeout=current.openai_evidence_review_timeout_seconds,
            )
            self.trace["analyzer_mode"] = current.analyzer_mode
            if current.analyzer_mode == "hybrid":
                self.trace["model_assessment_before_rule_merge"] = assessment.model_dump(
                    mode="json"
                )
                assessment = HybridAnalyzer.merge_assessments(
                    RuleBasedAnalyzer().assess(event), assessment
                )
                self.trace["rule_baseline_preserved"] = True
            await context.revalidate(event)
            return assessment

    bound = BoundAgent()
    try:
        return await _analyze_event_in_slot(
            signal.event,
            bound,
            principal,
            request.state.request_id,
            verification_context=context,
            verification_context_supplier=lambda: bound.result_context,
            llm_trace_supplier=lambda: bound.trace,
        )
    except AnalysisCapacityExceeded as exc:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from exc
    except Exception as exc:
        raise HTTPException(502, "Evidence review could not be completed") from exc


@asynccontextmanager
async def _analysis_slot():
    capacity = analysis_capacity
    try:
        await asyncio.wait_for(
            capacity.acquire(),
            timeout=settings.analysis_queue_timeout_seconds,
        )
    except TimeoutError as exc:
        raise AnalysisCapacityExceeded from exc
    try:
        yield
    finally:
        capacity.release()


async def _load_analysis_provider(request, principal, factory):
    try:
        async with _analysis_slot():
            return await _load_analysis_provider_in_slot(request, principal, factory)
    except AnalysisCapacityExceeded as error:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from error


async def _load_analysis_provider_in_slot(
    request, principal, factory, failure_detail="Analysis provider initialization is unavailable",
):
    check = getattr(request.state, "authentication_revalidator", None)
    await _analysis_caller_boundary(principal, check)
    try:
        provider = await settled_io(factory)
    except Exception as error:
        await _analysis_caller_boundary(principal, check)
        raise HTTPException(503, failure_detail) from error
    await _analysis_caller_boundary(principal, check)
    return provider


async def _analyze_event(
    event: SecurityEvent,
    analyzer: Analyzer,
    principal: Principal,
    request_id: str,
    verification_context: VerifiedSessionContext | None = None,
    verification_context_supplier: Callable[[], VerifiedSessionContext] | None = None,
    llm_trace_supplier: Callable[[], dict | None] | None = None,
    caller_authority_check: Callable[[], None] | None = None,
) -> AnalysisResult:
    async with _analysis_slot():
        return await _analyze_event_in_slot(
            event, analyzer, principal, request_id, verification_context,
            verification_context_supplier, llm_trace_supplier, caller_authority_check,
        )


async def _analyze_event_in_slot(
    event: SecurityEvent,
    analyzer: Analyzer,
    principal: Principal,
    request_id: str,
    verification_context: VerifiedSessionContext | None = None,
    verification_context_supplier: Callable[[], VerifiedSessionContext] | None = None,
    llm_trace_supplier: Callable[[], dict | None] | None = None,
    caller_authority_check: Callable[[], None] | None = None,
    verified_login_detection: VerifiedLoginDetection | None = None,
    delayed_login_review: DelayedLoginReview | None = None,
    wordpress_login_review: WordPressLoginReview | None = None,
    before_persist: Callable[[], None] | None = None,
    login_delivery: LoginDeliveryIdentity | None = None,
    remote_followup: RemoteReviewFollowup | None = None,
) -> AnalysisResult:
    """Internal pipeline; its caller must hold an analysis slot throughout."""
    # Live integrity scans must not block the event loop or release capacity
    # while an abandoned non-cancellable filesystem thread is still running.
    selected_audit_store = audit_store
    await _analysis_caller_boundary(principal, caller_authority_check)
    with ANALYSIS_PHASE_DURATION.labels("precheck").time():
        await _analysis_audit_boundary(selected_audit_store)
    await _analysis_caller_boundary(principal, caller_authority_check)
    started = perf_counter()
    normalized = ocsf_normalizer.normalize(event)
    detection = sigma_engine.evaluate(normalized)
    async def revalidate_caller():
        await _analysis_caller_boundary(principal, caller_authority_check)

    with (
        bind_analysis_authority(revalidate_caller),
        ANALYSIS_PHASE_DURATION.labels("analyzer").time(),
        capture_hybrid_routing() as read_hybrid_routing,
    ):
        assessment = await analyzer.analyze(event)
        hybrid_routing = read_hybrid_routing() if analyzer.name == "hybrid" else None
    if verification_context is not None:
        assessment = assessment.model_copy(update={"requires_human_review": True})
    selected_context = (
        verification_context_supplier()
        if verification_context_supplier
        else verification_context
    )
    snapshot = selected_context.for_event(event) if selected_context is not None else None
    if (
        snapshot is not None
        and snapshot.get("scope") == LIVE_SESSION_SCOPE
        and event.action == "ADMIN"
        and event.resource.required_role is None
        and snapshot["signal"]["signature_verified"] is True
        and snapshot["policy"]["origin"] == "server_owned_configuration"
        and all(
            snapshot["policy"][key] is True
            for key in ("resource_registered", "role_permitted", "action_permitted")
        )
    ):
        detection = sigma_engine.evaluate(normalized, verified_admin_scope=True)
    safe_assessment = enforce_assessment_safety(assessment, event)
    verified_controls = None
    if snapshot is not None:
        safe_assessment, verified_controls = enforce_verified_review_safety(
            safe_assessment, snapshot
        )
    verified_priority = (
        verified_login_detection is not None and verified_login_detection.disposition == Takeover.PRIORITY_REVIEW
    )
    wordpress_requires_review = (
        wordpress_login_review is not None
        and wordpress_login_review.disposition in {"review", "policy_denied", "repeated_invalid"}
    )
    if verified_priority or delayed_login_review is not None or wordpress_requires_review:
        updates = {"requires_human_review": True}
        if safe_assessment.recommended_action == RecommendedAction.ALLOW:
            updates["recommended_action"] = RecommendedAction.HOLD_FOR_REVIEW
        safe_assessment = safe_assessment.model_copy(update=updates)
    decision = response_preview(safe_assessment, event)
    if delayed_login_review is not None:
        decision = decision.model_copy(update={
            "reason": "로그인 당시 회수된 기기와 접속 환경 변화가 관측됐습니다. "
            "인증 근거가 만료되어 운영자 검토가 필요합니다.",
        })
    analysis_identity = {}
    if login_delivery is not None:
        analysis_identity["analysis_id"] = login_delivery.analysis_id
    elif remote_followup is not None:
        analysis_identity["analysis_id"] = remote_followup.analysis_id
        analysis_identity["remote_review_followup_of"] = remote_followup.initial_analysis_id
    result = AnalysisResult(
        **analysis_identity,
        event_id=event.event_id,
        analyzer=analyzer.name,
        assessment=safe_assessment,
        policy_decision=decision,
        normalized_event=normalized,
        detection=detection,
        verified_login_detection=verified_login_detection,
        delayed_login_review=delayed_login_review,
        wordpress_login_review=wordpress_login_review,
        login_delivery_sha256=login_delivery.payload_sha256 if login_delivery is not None else None,
        verification_context=snapshot,
        llm_trace=llm_trace_supplier() if llm_trace_supplier else None,
        hybrid_routing=hybrid_routing,
        verified_review_controls=verified_controls,
        latency_ms=round((perf_counter() - started) * 1000, 2),
        tenant_id=principal.tenant_id,
        actor_id=principal.subject,
        request_id=request_id,
    )
    await _analysis_caller_boundary(principal, caller_authority_check)
    if audit_store is not selected_audit_store:
        raise RuntimeError("analysis audit store changed; refusing persistence")
    if before_persist is not None:
        before_persist()
    with ANALYSIS_PHASE_DURATION.labels("audit_write").time():
        await selected_audit_store.save(result)
    if hybrid_routing is not None:
        HYBRID_ANALYSIS_ROUTES.labels(
            hybrid_routing.state, hybrid_routing.fallback_reason or "none",
        ).inc()
    await _analysis_caller_boundary(principal, caller_authority_check)
    # A full audit scan may be slow. Revalidate evidence after it, so source
    # withdrawal/expiry during this added I/O cannot bypass the existing check.
    await _analysis_audit_boundary(selected_audit_store, result)
    if selected_context is not None:
        # Audit completion may have awaited another writer. Recheck before
        # delivery, retaining any committed historical record on rejection.
        await selected_context.revalidate(event)
    await _analysis_caller_boundary(principal, caller_authority_check)
    # Keep committed history on post-commit withdrawal, but deny delivery from
    # a replaced authority or a database below the configured minimum history.
    if audit_store is not selected_audit_store:
        raise RuntimeError("analysis audit store changed before delivery")
    return result


async def _analysis_caller_boundary(principal, check=None):
    if check is not None:
        await settled_io(check)
    expiry = principal.authentication_expires_at
    if (principal.auth_method == "oidc" and expiry is None) or (
        expiry is not None and datetime.now(UTC) >= expiry
    ):
        raise HTTPException(401, "Caller authentication expired")
    if Role.ANALYST not in principal.effective_roles:
        raise HTTPException(403, "Insufficient role for analysis")


async def _analysis_audit_boundary(store, expected_result=None):
    if audit_store is not store:
        raise RuntimeError("analysis audit store changed")
    if isinstance(store, (AuditStore, SQLiteAuditStore)):
        if expected_result is not None:
            # Each local backend verifies the persisted row, not just its cache.
            await settled_io(store.verify_saved, expected_result)
            integrity = {"ok": True}
        else:
            integrity = await settled_io(
                store.writer_integrity if isinstance(store, AuditStore) else store.integrity
            )
        if audit_store is not store:
            raise RuntimeError("analysis audit store changed during integrity check")
        if integrity.get("ok") is False:
            raise RuntimeError("audit log integrity check failed; refusing analysis delivery")


@app.post("/response/preview", response_model=PolicyDecision)
def preview(request: ResponsePreviewRequest, _: AnalystPrincipal) -> PolicyDecision:
    return response_preview(request.assessment, request.event)


@app.post("/evaluation/run", response_model=EvaluationSummary)
async def evaluate(
    evaluation_request: EvaluationRequest, request: Request, principal: AdminPrincipal,
) -> EvaluationSummary:
    async def revalidate_admin():
        await _analysis_caller_boundary(
            principal, getattr(request.state, "authentication_revalidator", None)
        )
        if Role.ADMIN not in principal.effective_roles:
            raise HTTPException(403, "Administrator role is required for evaluation")

    class AuthorizedEvaluationAnalyzer:
        def __init__(self, delegate):
            self.delegate = delegate
            self.name = delegate.name

        async def analyze(self, event):
            try:
                async with _analysis_slot():
                    await revalidate_admin()
                    with bind_analysis_authority(revalidate_admin):
                        try:
                            assessment = await self.delegate.analyze(event)
                        except Exception:
                            await revalidate_admin()
                            raise
                        await revalidate_admin()
                        return assessment
            except AnalysisCapacityExceeded as error:
                # Admission failure is infrastructure, not a scored model error.
                raise HTTPException(
                    429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
                ) from error

    try:
        async with evaluation_runtime(
            request, settings, lambda: build_analyzer(evaluation_request.analyzer), revalidate_admin,
        ) as analyzer:
            summary = await run_evaluation(
                AuthorizedEvaluationAnalyzer(analyzer),
                evaluation_request.runs_per_scenario,
                evaluation_request.concurrency,
            )
        # Client disposal can await transport I/O. Do not deliver using authority
        # checked only before that additional wait.
        async with _analysis_slot():
            await revalidate_admin()
        return summary
    except EvaluationRuntimeUnavailable as error:
        raise HTTPException(503, "Evaluation runtime is unavailable") from error
    except AnalysisCapacityExceeded as error:
        raise HTTPException(
            429, "Analysis capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from error


@asynccontextmanager
async def _audit_query_slot():
    capacity = audit_query_capacity
    try:
        await asyncio.wait_for(
            capacity.acquire(), timeout=settings.audit_query_queue_timeout_seconds
        )
    except TimeoutError as error:
        raise HTTPException(
            503, "Audit query capacity is temporarily exhausted", headers={"Retry-After": "1"}
        ) from error
    try:
        yield
    finally:
        capacity.release()


async def _audit_boundary(store, principal, request):
    if audit_store is not store:
        raise AuditQueryUnavailable("audit serving store changed")
    check = getattr(request.state, "authentication_revalidator", None)
    if check is not None:
        await settled_io(check)
    expiry = principal.authentication_expires_at
    if (principal.auth_method == "oidc" and expiry is None) or (
        expiry is not None and datetime.now(UTC) >= expiry
    ):
        raise HTTPException(401, "Caller authentication expired")
    if audit_store is not store:
        raise AuditQueryUnavailable("audit serving store changed")


async def _audit_read_in_slot(store, method, principal, request, *args):
    """Internal: the route holds a query slot across source I/O and authorization."""
    return await _audit_call_in_slot(store, getattr(store, method), principal, request, *args)


async def _audit_call_in_slot(store, operation, principal, request, *args):
    await _audit_boundary(store, principal, request)
    value = await settled_io(operation, *args)
    await _audit_boundary(store, principal, request)
    return value


@app.get("/metrics", response_model=MetricsSummary)
async def metrics(request: Request, principal: ViewerPrincipal) -> MetricsSummary:
    async with _audit_query_slot():
        return await _audit_read_in_slot(audit_store, "metrics", principal, request, principal.tenant_id)


@app.get("/internal/metrics", include_in_schema=False)
def prometheus_metrics(_: MetricsPrincipal) -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/assurance/summary", response_model=AssuranceSummary)
def assurance_summary(_: ViewerPrincipal) -> AssuranceSummary:
    return assurance_registry.summary()


@app.get("/assurance/controls", response_model=list[ControlRecord])
def assurance_controls(
    _: AdminPrincipal,
    status: ControlStatus | None = None,
    domain: str | None = None,
) -> list[ControlRecord]:
    controls = assurance_registry.controls
    if status is not None:
        controls = [control for control in controls if control.status == status]
    if domain is not None:
        controls = [control for control in controls if control.domain == domain]
    return controls


@app.get("/assurance/controls/{control_id}", response_model=ControlRecord)
def assurance_control(control_id: str, _: AdminPrincipal) -> ControlRecord:
    try:
        return assurance_registry.get(control_id.upper())
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Control not found") from exc


@app.get("/results", response_model=list[AnalysisResult])
async def recent_results(
    request: Request,
    principal: ViewerPrincipal,
    limit: int = 20,
    review_status: ReviewStatus | None = None,
    risk_level: RiskLevel | None = None,
) -> list[AnalysisResult]:
    safe_limit = min(max(limit, 1), 100)
    async with _audit_query_slot():
        records = await _audit_read_in_slot(
            audit_store, "recent", principal, request, 100, principal.tenant_id
        )
    if review_status is not None:
        records = [record for record in records if record.review_status == review_status]
    if risk_level is not None:
        records = [record for record in records if record.assessment.risk_level == risk_level]
    return records[:safe_limit]


@app.get("/audit/results", response_model=AuditResultPage)
async def paged_results(
    request: Request,
    principal: ViewerPrincipal,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query(min_length=1, max_length=2048, pattern=r"^[A-Za-z0-9_-]+$")] = None,
    review_status: ReviewStatus | None = None,
    risk_level: RiskLevel | None = None,
    q: Annotated[str | None, Query(max_length=256)] = None,
    analyzer: Annotated[str | None, Query(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")] = None,
    hybrid_route: HybridRoutingFilter | None = None,
    hybrid_fallback_reason: HybridFallbackReason | None = None,
    analyzed_from: datetime | None = None,
    analyzed_before: datetime | None = None,
) -> AuditResultPage:
    async with _audit_query_slot():
        store = audit_store
        return await _audit_call_in_slot(
            store, audit_pager.page, principal, request,
            store, principal.tenant_id, limit, cursor, review_status, risk_level, q, analyzer,
            hybrid_route, hybrid_fallback_reason, analyzed_from, analyzed_before,
        )


@app.patch("/results/{event_id}/review", response_model=AnalysisResult)
async def update_review(
    event_id: str,
    request: ReviewUpdateRequest,
    principal: ResponderPrincipal,
    http_request: Request,
    response: Response,
) -> AnalysisResult:
    async with _audit_query_slot():
        updated = await _update_review_in_slot(event_id, request, principal, http_request)
        response.headers["ETag"] = review_etag(updated)
        response.headers["X-Review-Identity"] = review_identity(principal)
        return updated


async def _update_review_in_slot(event_id, request, principal, http_request):
    tag = parse_review_if_match(http_request.headers.getlist("if-match"))
    expected_identity = parse_review_identity(http_request.headers.getlist("x-review-identity"))
    require_review_identity(
        principal, expected_identity, tag, required=settings.audit_review_require_identity,
    )
    store = audit_store
    record = await _audit_read_in_slot(store, "get", principal, http_request, event_id, principal.tenant_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Result not found")
    require_review_match(
        record, tag,
        required=settings.audit_review_require_if_match or settings.audit_review_require_identity,
        transactional=isinstance(store, SQLiteAuditStore),
    )
    if record.review_status == ReviewStatus.NOT_REQUIRED:
        raise HTTPException(status_code=409, detail="This result does not require human review")

    allowed_transitions = {
        ReviewStatus.PENDING: {
            ReviewStatus.IN_REVIEW,
            ReviewStatus.RESOLVED,
            ReviewStatus.DISMISSED,
        },
        ReviewStatus.IN_REVIEW: {
            ReviewStatus.IN_REVIEW,
            ReviewStatus.RESOLVED,
            ReviewStatus.DISMISSED,
        },
        ReviewStatus.RESOLVED: {ReviewStatus.IN_REVIEW},
        ReviewStatus.DISMISSED: {ReviewStatus.IN_REVIEW},
    }
    if request.status not in allowed_transitions.get(record.review_status, set()):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot change review from {record.review_status.value} to {request.status.value}",
        )

    payload = record.model_dump()
    reviewer = request.reviewer if principal.auth_method == "disabled" else principal.subject
    if reviewer is None:
        raise HTTPException(status_code=422, detail="reviewer is required in local mode")
    payload.update(
        review_status=request.status,
        reviewer=reviewer,
        review_note=request.note,
        review_updated_at=datetime.now(UTC),
    )
    updated = AnalysisResult.model_validate(payload)
    await _audit_boundary(store, principal, http_request)
    require_review_identity(
        principal, expected_identity, tag, required=settings.audit_review_require_identity,
    )
    require_review_match(
        record, tag,
        required=settings.audit_review_require_if_match or settings.audit_review_require_identity,
        transactional=isinstance(store, SQLiteAuditStore),
    )
    if isinstance(store, SQLiteAuditStore):
        try:
            await store.save_review(updated, record)
        except AuditReviewConflict as error:
            if tag is not None:
                raise HTTPException(412, "Review version changed; reload the current result") from error
            raise
    else:
        await store.save(updated)
    # A committed historical review is retained even if delivery is now denied.
    await _audit_boundary(store, principal, http_request)
    if isinstance(store, (AuditStore, SQLiteAuditStore)):
        await _audit_call_in_slot(
            store, store.verify_saved, principal, http_request, updated
        )
    return updated


@app.get("/results/{event_id}", response_model=AnalysisResult)
async def result(
    event_id: str, request: Request, principal: ViewerPrincipal, response: Response,
) -> AnalysisResult:
    async with _audit_query_slot():
        store = audit_store
        record = await _audit_read_in_slot(
            store, "get", principal, request, event_id, principal.tenant_id
        )
    if record is None:
        raise HTTPException(status_code=404, detail="Result not found")
    response.headers["ETag"] = review_etag(record)
    response.headers["X-Review-Identity"] = review_identity(principal)
    response.headers["X-Review-Mode"] = "conditional" if isinstance(store, SQLiteAuditStore) else "unavailable"
    return record


@app.get("/dashboard/login-queue/deliveries/{analysis_id}", response_model=AnalysisResult)
async def replay_analysis_detail(
    analysis_id: Annotated[str, RoutePath(pattern=r"^[a-f0-9]{64}$")],
    request: Request, principal: ResponderPrincipal,
) -> AnalysisResult:
    async with _audit_query_slot():
        store = audit_store
        if not isinstance(store, SQLiteAuditStore):
            raise HTTPException(503, "Login delivery requires a SQLite audit store")
        reference = await _audit_call_in_slot(store, confirmed_delivery_reference, principal, request, principal, analysis_id)
        profile, event_id = reference
        record = await _audit_read_in_slot(store, "login_delivery", principal, request, analysis_id)
        if (
            record is None or record.event_id != event_id or record.tenant_id != principal.tenant_id
            or record.actor_id != profile.collector_subject or record.login_delivery_sha256 is None
        ):
            raise HTTPException(404, "Confirmed analysis not found")
        if reference != await _audit_call_in_slot(
            store, confirmed_delivery_reference, principal, request, principal, analysis_id,
        ):
            raise HTTPException(409, "Login queue reference changed; reload the queue")
        return record


handler = Mangum(app, lifespan="off")
