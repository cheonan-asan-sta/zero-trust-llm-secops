"""Preserve the Hybrid route on the analysis response and its persisted audit record."""

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from openai import APIConnectionError, APIStatusError, APITimeoutError
from prometheus_client import REGISTRY
from test_audit_query_admission import api as api  # noqa: PLC0414

from app import main
from app.analyzers.hybrid import HybridAnalyzer, capture_hybrid_routing
from app.analyzers.rule_based import RuleBasedAnalyzer
from app.analyzers.structured_response import ResponseDiagnostics, StructuredResponseFailure
from app.config import Settings
from app.grounded_prompting import GroundingValidationFailure
from app.models import HybridAnalysisRouting, RecommendedAction
from app.scenarios import synthetic_events
from app.services.audit import _summarize

PRIVATE_PROVIDER_DETAIL = "must-not-appear-in-audit-fixture"


class LocalModel:
    async def analyze(self, event):
        request = httpx.Request("POST", "http://invalid.local")
        if event.event_id == "time-budget":
            await asyncio.Event().wait()
        if event.event_id == "sdk-timeout":
            raise APITimeoutError(request)
        if event.event_id == "http-timeout":
            raise APIStatusError(
                PRIVATE_PROVIDER_DETAIL, response=httpx.Response(408, request=request), body=None,
            )
        if event.event_id == "provider":
            raise APIConnectionError(message=PRIVATE_PROVIDER_DETAIL, request=request)
        if event.event_id == "parse":
            raise StructuredResponseFailure(
                PRIVATE_PROVIDER_DETAIL, ResponseDiagnostics(status="completed")
            )
        if event.event_id == "grounding":
            raise GroundingValidationFailure(PRIVATE_PROVIDER_DETAIL)
        if event.event_id == "other-error":
            raise RuntimeError(PRIVATE_PROVIDER_DETAIL)
        if event.event_id == "cancel":
            raise asyncio.CancelledError()
        return RuleBasedAnalyzer().assess(event)


def fixture_event(event_id):
    return synthetic_events()[0].model_copy(update={"ground_truth": None, "event_id": event_id})


def test_metrics_separate_fallback_reasons_legacy_and_tenants(api):
    routes = {
        "rule": HybridAnalysisRouting(state="rule_only"),
        "model": HybridAnalysisRouting(state="model_reviewed"),
        "timeout": HybridAnalysisRouting(state="rule_fallback", fallback_reason="timeout"),
        "invalid": HybridAnalysisRouting(state="rule_fallback", fallback_reason="invalid_response"),
        "history": None,
    }
    latencies = {"rule": 9.0, "model": 321.0, "timeout": 1000.0, "invalid": 250.0, "history": 81.0}
    for name, route in routes.items():
        asyncio.run(api.store.save(api.first.model_copy(update={
            "analysis_id": uuid4().hex,
            "event_id": f"route-{name}",
            "analyzer": "hybrid",
            "hybrid_routing": route,
            "latency_ms": latencies[name],
        })))
    asyncio.run(api.store.save(api.first.model_copy(update={
        "analysis_id": uuid4().hex,
        "event_id": "another-tenant-timeout",
        "tenant_id": "other",
        "analyzer": "hybrid",
        "hybrid_routing": routes["timeout"],
        "latency_ms": 65000.0,
    })))
    response = api.client.get("/metrics", headers=api.headers)
    assert response.status_code == 200
    body = response.json()
    assert body["analyzer_counts"]["hybrid"] == 5
    assert body["hybrid_routing"] == {
        "rule_only": 1,
        "model_reviewed": 1,
        "rule_fallback": 2,
        "unknown_history": 1,
        "fallback_reason_counts": {"timeout": 1, "invalid_response": 1},
        "latency_by_route": {
            "rule_only": {"average_ms": 9.0, "p95_ms": 9.0},
            "model_reviewed": {"average_ms": 321.0, "p95_ms": 321.0},
            "rule_fallback": {"average_ms": 625.0, "p95_ms": 1000.0},
            "unknown_history": {"average_ms": 81.0, "p95_ms": 81.0},
        },
        "latency_by_fallback_reason": {
            "timeout": {"average_ms": 1000.0, "p95_ms": 1000.0},
            "invalid_response": {"average_ms": 250.0, "p95_ms": 250.0},
        },
    }
    page = api.client.get("/audit/results", params={
        "analyzer": "hybrid", "hybrid_route": "rule_fallback", "hybrid_fallback_reason": "timeout",
    }, headers=api.headers)
    assert page.status_code == 200
    assert [row["event_id"] for row in page.json()["items"]] == ["route-timeout"]
    assert "another-tenant-timeout" not in page.text


def test_recent_hybrid_summary_uses_the_same_half_open_window_as_audit_pages(api):
    end = datetime(2026, 12, 2, 15, 0, tzinfo=UTC)
    start = end - timedelta(hours=1)
    route = HybridAnalysisRouting(state="rule_fallback", fallback_reason="timeout")
    entries = [
        api.first.model_copy(update={
            "analysis_id": uuid4().hex,
            "analyzer": "hybrid",
            "hybrid_routing": route,
            "analyzed_at": timestamp,
            "latency_ms": latency,
        })
        for timestamp, latency in (
            (start - timedelta(microseconds=1), 40000), (start, 900),
            (end - timedelta(microseconds=1), 700), (end, 60000),
        )
    ]
    overview = _summarize(entries, now=end)
    assert overview.hybrid_routing.rule_fallback == 4
    recent = overview.hybrid_recent_hour
    assert recent.analyzed_from == start and recent.analyzed_before == end
    assert recent.summary.rule_fallback == 2
    assert recent.summary.fallback_reason_counts == {"timeout": 2}
    recent_timing = recent.summary.latency_by_fallback_reason["timeout"]
    assert recent_timing.average_ms == 800 and recent_timing.p95_ms == 900
    assert overview.hybrid_routing.latency_by_route["rule_fallback"].p95_ms == 60000


@pytest.mark.parametrize("timeout_id", ["sdk-timeout", "http-timeout"])
def test_provider_cooldown_is_reported_and_searchable_through_the_api(api, monkeypatch, timeout_id):
    analyzer = HybridAnalyzer(Settings(
        _env_file=None, hybrid_review_all=True, hybrid_provider_failure_threshold=1,
    ), llm=LocalModel())
    monkeypatch.setattr(main, "get_analyzer", lambda: analyzer)
    metric = "secops_hybrid_analysis_routes_total"
    tags = {"state": "rule_fallback", "fallback_reason": "provider_cooldown"}
    before = REGISTRY.get_sample_value(metric, tags) or 0
    for event_id, expected in [(timeout_id, "timeout"), ("model-success", "provider_cooldown")]:
        response = api.client.post(
            "/analysis", json=fixture_event(event_id).model_dump(mode="json"), headers=api.headers,
        )
        assert response.status_code == 200
        result = response.json()
        assert result["hybrid_routing"] == {"state": "rule_fallback", "fallback_reason": expected}
        assert result["assessment"]["requires_human_review"]
        assert api.client.get(f"/results/{event_id}", headers=api.headers).json() == result
    metrics = api.client.get("/metrics", headers=api.headers).json()
    assert metrics["hybrid_routing"]["fallback_reason_counts"] == {"timeout": 1, "provider_cooldown": 1}
    found = api.client.get("/audit/results", params={
        "hybrid_fallback_reason": "provider_cooldown",
    }, headers=api.headers).json()
    assert [item["event_id"] for item in found["items"]] == ["model-success"]
    assert REGISTRY.get_sample_value(metric, tags) == before + 1


def test_model_failure_replaces_allow_with_review_in_the_response_and_audit(api, monkeypatch):
    analyzer = HybridAnalyzer(
        Settings(_env_file=None, hybrid_review_all=True), llm=LocalModel(),
    )
    monkeypatch.setattr(main, "get_analyzer", lambda: analyzer)
    event = fixture_event("http-timeout")
    assert RuleBasedAnalyzer().assess(event).recommended_action == RecommendedAction.ALLOW
    response = api.client.post("/analysis", json=event.model_dump(mode="json"), headers=api.headers)
    assert response.status_code == 200
    result = response.json()
    assert result["assessment"]["recommended_action"] == RecommendedAction.HOLD_FOR_REVIEW
    assert result["policy_decision"]["action"] == RecommendedAction.HOLD_FOR_REVIEW
    assert result["policy_decision"]["requires_human_review"] is True
    assert api.client.get(f"/results/{event.event_id}", headers=api.headers).json() == result


@pytest.mark.parametrize(
    ("event_id", "reason"),
    [
        ("model-success", None),
        ("time-budget", "timeout"),
        ("sdk-timeout", "timeout"),
        ("http-timeout", "timeout"),
        ("provider", "provider_error"),
        ("parse", "invalid_response"),
        ("grounding", "invalid_response"),
        ("other-error", "review_error"),
    ],
)
def test_routing_persists_identical_metadata_without_provider_details(
    api, monkeypatch, event_id, reason
):
    hybrid = HybridAnalyzer(
        Settings(_env_file=None, hybrid_review_all=True, hybrid_llm_timeout_seconds=0.5),
        llm=LocalModel(),
    )
    event = fixture_event(event_id)
    monkeypatch.setattr(main, "get_analyzer", lambda: hybrid)
    submitted = api.client.post(
        "/analysis", json=event.model_dump(mode="json"), headers=api.headers
    )
    assert submitted.status_code == 200
    saved = api.client.get(f"/results/{event_id}", headers=api.headers)
    assert saved.status_code == 200 and saved.json() == submitted.json()
    assert saved.json()["hybrid_routing"] == {
        "state": "rule_fallback" if reason else "model_reviewed",
        "fallback_reason": reason,
    }
    assert PRIVATE_PROVIDER_DETAIL not in saved.text
    if reason:
        assessment = saved.json()["assessment"]
        baseline = RuleBasedAnalyzer().assess(event)
        assert assessment["violation_type"] == baseline.violation_type
        assert assessment["requires_human_review"] is True
        assert saved.json()["review_status"] == "PENDING"


def test_rule_only_is_distinct_from_legacy_and_concurrent_routes_are_task_local(api, monkeypatch):
    configured = HybridAnalyzer(Settings(_env_file=None), llm=LocalModel())
    monkeypatch.setattr(main, "get_analyzer", lambda: configured)
    response = api.client.post(
        "/analysis", headers=api.headers, json=fixture_event("rule-only").model_dump(mode="json")
    )
    assert response.json()["hybrid_routing"] == {"state": "rule_only", "fallback_reason": None}
    legacy = api.client.get("/results/audit-cancel-1", headers=api.headers)
    assert legacy.status_code == 200 and "hybrid_routing" not in legacy.json()
    assert "hybrid_routing" not in api.first.model_dump(mode="json")

    async def run():
        analyzer = HybridAnalyzer(
            Settings(_env_file=None, hybrid_review_all=True), llm=LocalModel()
        )

        async def capture(event_id):
            with capture_hybrid_routing() as read_route:
                assert read_route() is None
                await analyzer.analyze(fixture_event(event_id))
                await asyncio.sleep(0)
                return read_route().state, read_route().fallback_reason

        assert await asyncio.gather(capture("model-success"), capture("parse")) == [
            ("model_reviewed", None),
            ("rule_fallback", "invalid_response"),
        ]
        with capture_hybrid_routing() as read_route:
            with pytest.raises(asyncio.CancelledError):
                await analyzer.analyze(fixture_event("cancel"))
            assert read_route() is None

    asyncio.run(run())


def test_batch_keeps_model_and_fallback_records_separate(api, monkeypatch):
    analyzer = HybridAnalyzer(Settings(_env_file=None, hybrid_review_all=True), llm=LocalModel())
    monkeypatch.setattr(main, "get_analyzer", lambda: analyzer)
    events = [fixture_event("model-success"), fixture_event("provider"), fixture_event("parse")]
    response = api.client.post(
        "/analysis/batch",
        headers=api.headers,
        json={"events": [event.model_dump(mode="json") for event in events]},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    assert len({record["analysis_id"] for record in results}) == len(events)
    assert [record["hybrid_routing"]["fallback_reason"] for record in results] == [
        None,
        "provider_error",
        "invalid_response",
    ]
    for event, expected in zip(events, results, strict=True):
        saved = api.client.get(f"/results/{event.event_id}", headers=api.headers)
        assert saved.status_code == 200 and saved.json() == expected
