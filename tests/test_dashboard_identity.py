import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from app import security
from app.config import Settings
from app.main import app
from scripts.local_oidc_authority import LocalOIDCAuthority
from tests.test_api_key_accounts import account

client = TestClient(app)


@pytest.mark.parametrize("role,expected", [
    ("viewer", ["viewer"]),
    ("analyst", ["analyst", "viewer"]),
    ("admin", ["admin", "analyst", "responder", "viewer"]),
])
def test_identity_uses_verified_principal_without_credentials(monkeypatch, role, expected):
    key = "synthetic-ui-key"
    settings = Settings(
        _env_file=None, auth_mode="api_key", api_key_sha256=sha256(key.encode()).hexdigest(),
        api_key_subject="verified-viewer", api_key_tenant_id="verified-tenant", api_key_roles=role,
    )
    monkeypatch.setattr("app.security.get_settings", lambda: settings)
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"X-API-Key": "incorrect"}).status_code == 401
    response = client.get("/auth/me?tenant_id=other-tenant", headers={
        "X-API-Key": key, "X-User": "other-user", "X-Tenant-ID": "other-tenant",
    })
    assert response.status_code == 200
    assert response.json() == {
        "subject": "verified-viewer", "tenant_id": "verified-tenant",
        "roles": expected, "auth_method": "api_key",
    }
    assert response.headers["cache-control"] == "no-store"
    assert key not in response.text
    assert sha256(key.encode()).hexdigest() not in response.text
    if role == "viewer":
        assert client.post("/events/simulate", headers={"X-API-Key": key},
                           json={"count": 1}).status_code == 403


def test_metrics_account_can_scrape_only_aggregate_metrics(monkeypatch, tmp_path):
    accounts = tmp_path / "accounts.json"
    accounts.write_text(json.dumps({"schema": "api-key-accounts-1", "accounts": [
        account("monitoring", "synthetic-metrics-key", roles=["metrics"]),
        account("tenant-viewer", "synthetic-viewer-key", roles=["viewer"]),
    ]}), encoding="utf-8")
    settings = Settings(
        _env_file=None, auth_mode="api_key", api_key_roles="admin", api_key_accounts_path=accounts,
        api_key_sha256=sha256(b"synthetic-admin-key").hexdigest(),
    )
    monkeypatch.setattr("app.security.get_settings", lambda: settings)
    private_metrics = "/internal/metrics"
    assert client.get(private_metrics).status_code == 401
    assert client.get(private_metrics, headers={"X-API-Key": "synthetic-viewer-key"}).status_code == 403
    monitor_headers = {"X-API-Key": "synthetic-metrics-key"}
    scrape = client.get(private_metrics, headers=monitor_headers)
    assert scrape.status_code == 200 and scrape.headers["cache-control"] == "no-store"
    assert 'secops_hybrid_analysis_routes_total{fallback_reason="provider_cooldown",state="rule_fallback"}' in scrape.text
    assert 'secops_hybrid_analysis_routes_total{fallback_reason="none",state="model_reviewed"}' in scrape.text
    assert monitor_headers["X-API-Key"] not in scrape.text
    for path in ("/auth/me", "/metrics", "/audit/results", "/zero-trust/policies", "/dashboard/jobs"):
        assert client.get(path, headers=monitor_headers).status_code == 403
    assert client.post("/events/simulate", headers=monitor_headers, json={"count": 1}).status_code == 403
    assert client.get(private_metrics, headers={"X-API-Key": "synthetic-admin-key"}).status_code == 200
    accounts.write_text(json.dumps({"schema": "api-key-accounts-1", "accounts": []}), encoding="utf-8")
    assert client.get(private_metrics, headers=monitor_headers).status_code == 401


def test_signed_oidc_metrics_role_requires_current_authority(monkeypatch, tmp_path):
    revocations = tmp_path / "revocations.json"
    try:
        with LocalOIDCAuthority() as authority:
            payload = {"schema": "oidc-revocations-1", "issuer": authority.issuer, "subjects": []}
            revocations.write_text(json.dumps(payload), encoding="utf-8")
            settings = Settings(
                _env_file=None, app_environment="test", auth_mode="oidc",
                oidc_issuer=authority.issuer, oidc_audience=authority.audience,
                oidc_jwks_url=authority.jwks_url, oidc_revoked_subjects_path=revocations,
            )
            monkeypatch.setattr(security, "get_settings", lambda: settings)
            token = authority.issue(sub="local-monitor", tenant_id="tenant-a", roles=["metrics"])
            headers = {"Authorization": f"Bearer {token}"}
            path = "/internal/metrics"
            admitted = client.get(path, headers=headers)
            assert admitted.status_code == 200 and token not in admitted.text
            assert authority.fetches >= 1
            assert client.get("/audit/results", headers=headers).status_code == 403
            unauthorized = authority.issue(roles=["viewer"])
            assert client.get(path, headers={"Authorization": f"Bearer {unauthorized}"}).status_code == 403
            expired = authority.issue(roles=["metrics"], exp=datetime.now(UTC) - timedelta(seconds=1))
            assert client.get(path, headers={"Authorization": f"Bearer {expired}"}).status_code == 401
            payload["subjects"] = [{"tenant_id": "tenant-a", "subject": "local-monitor"}]
            revocations.write_text(json.dumps(payload), encoding="utf-8")
            assert client.get(path, headers=headers).status_code == 401
    finally:
        security._jwks_client.cache_clear()
