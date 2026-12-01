import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from openai import InternalServerError

from app.models import SecurityAssessment
from scripts import evaluate_cross_domain_llm as runner


@pytest.mark.parametrize("retry_enabled, expected_attempts", [(False, 1), (True, 2)])
def test_evaluation_retries_only_within_explicit_attempt_budget(
    monkeypatch, tmp_path, retry_enabled, expected_attempts
):
    calls = []
    monkeypatch.setenv("OPENAI_API_KEY", "mock-evaluation-only")
    monkeypatch.setattr(
        runner,
        "frozen_cases",
        lambda: {
            "m001": (
                {"domain": "privilege", "truth": True},
                {"action": "READ", "values": {"resource": {"required_role": "admin"}}},
            )
        },
    )

    async def request(client, **kwargs):
        calls.append(kwargs["input"])
        if len(calls) == 1:
            response = httpx.Response(503, request=httpx.Request("POST", "https://example.test"))
            raise InternalServerError("temporary outage", response=response, body=None)
        data = SecurityAssessment(
            risk_score=60,
            risk_level="HIGH",
            violation_type="ACCESS_POLICY_VIOLATION",
            rationale="The observed role differs from the required resource role.",
            recommended_action="HOLD_FOR_REVIEW",
            evidence=["resource.required_role", "user.role"],
            confidence=0.9,
            requires_human_review=True,
        )
        return (
            SimpleNamespace(model=runner.MODEL, output_parsed=data),
            SimpleNamespace(as_dict=lambda: {"input_tokens": 100, "output_tokens": 50}),
        )

    monkeypatch.setattr(runner, "parse_structured_response", request)
    output = tmp_path / "evaluation"
    asyncio.run(runner.run(output, None, retry_provider_5xx=retry_enabled))
    report = json.loads((output / "report.json").read_bytes())
    assert len(calls) == report["attempts"] == expected_attempts
    assert report["unknown_usage_attempts"] == 1
    assert report["target_passed"] is retry_enabled
    if retry_enabled:
        assert calls[0] == calls[1]
        assert report["retried_cases"] == 1
    else:
        assert report["errors"] == {"m001": "InternalServerError"}
