"""Offline checks for the opt-in recording panel. No external services."""
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app import serim_portal_activity as activity
from app import serim_studio as studio
from app.analyzers.rule_based import RuleBasedAnalyzer
from app.security import Principal, Role, get_principal

ORIGIN = "http://127.0.0.1:52111"
HEADERS = {"Origin": ORIGIN, "X-Dashboard-Action": "1"}
BODY = {"grant_ref": "a" * 32}
SIGNAL = "/portal-activity/device-risk"
ADVICE = "/portal-activity/advisory"
USER = Principal("demo", "local", frozenset({Role.RESPONDER}), "api_key")


@pytest.fixture
def demo(monkeypatch):
    app = FastAPI()
    app.include_router(studio.router)
    app.dependency_overrides[get_principal] = lambda: USER
    client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 40100))
    profile = activity.PortalProfile(tenant_id="local", backend_port=52377, bridge="f"*64, studio=True)
    case = activity.StudioCase(
        document_id=5, subject_id=92, title="Sample-private", employee="Employee-private", active=True,
        approved_at="today", allowed_ref="b"*32, allowed_at="today", risk_ref=None, risk_at=None,
        denied_ref=None, denied_at=None, policy=None, **BODY,
    )
    monkeypatch.setattr(studio, "portal_profile", lambda _: profile)
    monkeypatch.setattr(studio, "read_journal", lambda *_: activity.PortalDecisions(
        records=[], studio=activity.StudioState(current=case)))
    monkeypatch.setattr(studio, "_requested", set())
    return client, profile, case


def test_replay_changes_policy_and_refuses_unspent_grant(demo):
    _, _, case = demo
    result = studio.evaluate(case, USER)
    assert result.before == "ALLOW" and result.after == "DENY"
    assert result.previous_grant_denied and result.status == "REVOKED"
    assert "DEVICE_COMPROMISED" in result.reasons
    assert "grant_token" not in result.model_dump_json()


def test_studio_requires_local_opt_in_and_exact_approval(demo):
    client, profile, case = demo
    profile.studio = False
    assert client.post(SIGNAL, headers=HEADERS, json=BODY).status_code == 404
    profile.studio = True
    assert client.post(SIGNAL, json=BODY).status_code == 403
    assert client.post(SIGNAL, headers={**HEADERS, "Origin": "https://example.org"}, json=BODY).status_code == 403
    assert client.post(SIGNAL, headers=HEADERS, json={**BODY, "subject_id": 92}).status_code == 422
    assert client.post(SIGNAL, headers=HEADERS, json={"grant_ref": "c"*32}).status_code == 409
    case.active = False
    assert client.post(SIGNAL, headers=HEADERS, json=BODY).status_code == 409
    case.active, case.allowed_ref = True, None
    assert client.post(SIGNAL, headers=HEADERS, json=BODY).status_code == 409
    client.app.dependency_overrides[get_principal] = lambda: Principal(
        "viewer", "local", frozenset({Role.VIEWER}), "api_key")
    assert client.post(SIGNAL, headers=HEADERS, json=BODY).status_code == 403


def test_profile_production_and_tenant_boundary(monkeypatch, tmp_path):
    file = tmp_path / "profile.json"
    file.write_text(activity.PortalProfile(tenant_id="other", backend_port=52377, bridge="a"*64).model_dump_json())
    settings = SimpleNamespace(serim_portal_activity_profile=file, app_environment="production")
    monkeypatch.setattr(activity, "get_settings", lambda: settings)
    with pytest.raises(HTTPException) as exc:
        activity.portal_profile(USER)
    assert exc.value.status_code == 404
    settings.app_environment = "local"
    with pytest.raises(HTTPException) as exc:
        activity.portal_profile(USER)
    assert exc.value.status_code == 403


@pytest.mark.parametrize("failure", [False, True])
def test_advisory_separate_opt_in_sanitized_once_and_no_writes(demo, monkeypatch, failure):
    client, profile, case = demo
    calls = []
    monkeypatch.delenv("SERIM_STUDIO_OPENAI_FILE", raising=False)

    class FakeAnalyzer:
        def __init__(self, settings, *, single_attempt):
            assert single_attempt

        async def analyze(self, event):
            calls.append(event)
            if failure:
                raise TimeoutError
            return RuleBasedAnalyzer().assess(event)

        async def close(self):
            pass

    monkeypatch.setattr(studio, "OpenAIAnalyzer", FakeAnalyzer)
    monkeypatch.setattr(studio, "get_settings", lambda: SimpleNamespace(openai_api_key=True, openai_model="fake"))
    assert client.post(ADVICE, headers=HEADERS, json=BODY).status_code == 404
    profile.advisory = True
    assert client.post(ADVICE, headers=HEADERS, json=BODY).status_code == 409
    case.policy = studio.evaluate(case, USER)
    case.risk_ref, case.active = "e"*32, False
    before = case.model_dump()
    result = client.post(ADVICE, headers=HEADERS, json=BODY)
    assert result.status_code == (503 if failure else 200)
    assert client.post(ADVICE, headers=HEADERS, json=BODY).status_code == 409
    assert len(calls) == 1 and calls[0].user.user_id == "demo-employee-1"
    assert all(value not in calls[0].model_dump_json() for value in (case.employee, case.title, case.grant_ref))
    assert case.model_dump() == before



def test_local_advisory_file_is_scoped_and_single_use(demo, monkeypatch, tmp_path):
    from app.config import Settings

    client, profile, case = demo
    profile.advisory = True
    case.policy = studio.evaluate(case, USER)
    case.risk_ref, case.active = "d"*32, False
    file = tmp_path / "demo.env"
    monkeypatch.setenv("SERIM_STUDIO_OPENAI_FILE", str(file))
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    base = Settings(_env_file=None, openai_api_key=None)
    monkeypatch.setattr(studio, "get_settings", lambda: base)
    assert client.post(ADVICE, headers=HEADERS, json=BODY).status_code == 503
    file.write_text("OPENAI_API_KEY=not-a-real-key\nOPENAI_MODEL=gpt-5.4-mini\nOPENAI_MAX_OUTPUT_TOKENS=1", encoding="utf8")
    calls = []

    class FakeAnalyzer:
        def __init__(self, settings, *, single_attempt):
            assert settings.openai_api_key.get_secret_value() == "not-a-real-key"
            assert settings.openai_max_output_tokens == base.openai_max_output_tokens
            assert single_attempt and settings.openai_few_shot_count == 0

        async def analyze(self, event):
            calls.append(event)
            return RuleBasedAnalyzer().assess(event)

        async def close(self):
            pass

    monkeypatch.setattr(studio, "OpenAIAnalyzer", FakeAnalyzer)
    result = client.post(ADVICE, headers=HEADERS, json=BODY)
    assert result.status_code == 200 and result.json()["risk_ref"] == case.risk_ref
    assert "not-a-real-key" not in result.text and base.openai_api_key is None
    assert client.post(ADVICE, headers=HEADERS, json=BODY).status_code == 409
    assert len(calls) == 1
