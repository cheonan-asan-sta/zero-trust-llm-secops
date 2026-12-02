"""Run a disposable loopback Keycloak OTP, app approval and revocation test."""

import argparse
import hashlib
import hmac
import json
import re
import secrets
import subprocess
import time
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import security
from app.config import Settings
from app.services.account_takeover import Factor, Takeover, assess_login
from app.services.web_access_evidence import digest as web_identity_digest
from app.zero_trust_api import install_zero_trust_error_handlers, zero_trust_router
from app.zero_trust_models import ProtectedAccessRequest
from scripts import (
    local_ato_device_acceptance,
    local_keycloak_detection_acceptance,
    local_oidc_redirect_lab,
    local_oidc_web_access,
    local_session_analysis_lab,
)
from scripts.evaluate_auth_fanout_holdout import (
    new_lab,
    open_operator_client,
    operator_scope,
    record,
)
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.f1_lab.web_request_capture import RequestCaptureMiddleware
from scripts.keycloak_live_authority import KeycloakLiveAuthority
from scripts.local_keycloak_evidence_collector import (
    LocalKeycloakEvidenceCollector,
    submit_auth_alert_triage,
)
from scripts.local_keycloak_login_history import fetch_login_history
from scripts.local_session_analysis_lab import LocalSessionAnalysisLab

IMAGE = "quay.io/keycloak/keycloak:26.8.0"
REALM = "zt-acceptance"
CLIENT_ID = "local-gateway"
AUTHORITY_CLIENT = "local-authority-reader"
TEST_USER = "local-analyst"
ADMIN = "fixture-admin"
TENANT = "local-lab"


def docker(*args):
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=35, check=False
    )
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed")
    return result.stdout.strip()


def realm(password, otp_seed, authority_secret, *, login_detection=False, dashboard_recovery=False):
    configuration = {
        "realm": REALM,
        "enabled": True,
        "sslRequired": "none",
        "eventsEnabled": True,
        "roles": {"realm": [{"name": role} for role in ("analyst", "viewer")]},
        "clients": [
            {
                "clientId": CLIENT_ID,
                "protocol": "openid-connect",
                "publicClient": True,
                "directAccessGrantsEnabled": True,
                "standardFlowEnabled": False,
                "protocolMappers": [
                    {
                        "name": "local-tenant",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-hardcoded-claim-mapper",
                        "config": {
                            "claim.name": "tenant_id",
                            "claim.value": TENANT,
                            "jsonType.label": "String",
                            "id.token.claim": "true",
                        },
                    },
                    {
                        "name": "local-roles",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-usermodel-realm-role-mapper",
                        "config": {
                            "claim.name": "roles",
                            "jsonType.label": "String",
                            "multivalued": "true",
                            "id.token.claim": "true",
                        },
                    },
                ],
            },
            {
                "clientId": AUTHORITY_CLIENT,
                "protocol": "openid-connect",
                "publicClient": False,
                "secret": authority_secret,
                "serviceAccountsEnabled": True,
                "standardFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "fullScopeAllowed": True,
            },
        ],
        "users": [
            {
                "username": TEST_USER,
                "enabled": True,
                "firstName": "Local",
                "lastName": "Fixture",
                "email": "local-analyst@example.invalid",
                "emailVerified": True,
                "realmRoles": ["analyst"],
                "credentials": [
                    {"type": "password", "value": password, "temporary": False},
                    {
                        "type": "otp",
                        "userLabel": "fixture-totp",
                        "secretData": json.dumps({"value": otp_seed}),
                        "credentialData": json.dumps(
                            {
                                "subType": "totp",
                                "digits": 6,
                                "counter": 0,
                                "period": 30,
                                "algorithm": "HmacSHA1",
                            }
                        ),
                    },
                ],
            }
        ],
    }
    if login_detection:
        template = configuration["users"][0]
        cases = local_keycloak_detection_acceptance.CASES
        if dashboard_recovery:
            cases += local_keycloak_detection_acceptance.DASHBOARD_CASES
        for case in cases:
            username = local_keycloak_detection_acceptance.username(case)
            credentials = [template["credentials"][0], {
                **template["credentials"][1], "secretData": json.dumps({"value": otp_seed + username}),
            }]
            configuration["users"].append({
                **template, "username": username, "email": username + "@example.invalid", "credentials": credentials,
            })
    return configuration


def fixture_otp(seed, *, unix_time=None):
    counter = int(time.time() if unix_time is None else unix_time) // 30
    digest = hmac.new(seed.encode(), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def fixture_admin_authorization(client, base, admin_password):
    admin = client.post(
        f"{base}/realms/master/protocol/openid-connect/token",
        data={
            "client_id": "admin-cli",
            "grant_type": "password",
            "username": ADMIN,
            "password": admin_password,
        },
    )
    admin.raise_for_status()
    return {"Authorization": "Bearer " + admin.json()["access_token"]}


def provision_authority_reader(client, base, admin_password):
    authorization = fixture_admin_authorization(client, base, admin_password)
    admin_base = f"{base}/admin/realms/{REALM}"
    clients = admin_base + "/clients"

    def client_id(name):
        response = client.get(clients, params={"clientId": name}, headers=authorization)
        response.raise_for_status()
        return next(row["id"] for row in response.json() if row["clientId"] == name)

    account_path = f"{clients}/{client_id(AUTHORITY_CLIENT)}/service-account-user"
    account = client.get(account_path, headers=authorization)
    account.raise_for_status()
    realm_management = client_id("realm-management")
    role = client.get(f"{clients}/{realm_management}/roles/view-users", headers=authorization)
    role.raise_for_status()
    mappings = f"{admin_base}/users/{account.json()['id']}/role-mappings/clients/{realm_management}"
    assigned = client.post(mappings, json=[role.json()], headers=authorization)
    assigned.raise_for_status()


def verify_operator_fanout(root, settings, provider_client, password, fresh_sign_in):
    """Re-read a real OTP observation after withdrawing the exact operator approval."""
    history = [("scope", index) for index in range(9)]
    bundle = local_session_analysis_lab.remote_policy_bundle()
    resource = next(item for item in bundle["resources"] if item["resource_id"] == "remote-read")
    resource["actions"] = ["READ", "REMOTE_ACCESS"]
    with patch.object(local_session_analysis_lab, "remote_policy_bundle", return_value=bundle):
        lab = new_lab(root, "operator-fanout", history)
    collector = LocalKeycloakEvidenceCollector(lab, settings, provider_client)
    case = {"method": "vpn", "rate": "normal"}
    start = datetime.now(UTC) + timedelta(seconds=2)
    approval = operator_scope(lab, start, [f"observed-target-{i}" for i in range(len(history))])
    approval.update(remote_resource_id="remote-read", valid_from=start.isoformat())
    route = "/zero-trust/auth-alerts/fanout-approvals/permission-check"
    with ExitStack() as stack:
        app, collector_headers, approver_headers, _ = open_operator_client(
            lab, stack, lambda: datetime.now(UTC),
        )
        response = app.put(route, headers=approver_headers, json=approval)
        response.raise_for_status()
        assert response.json()["approved_by"] == "drill-responder"
        time.sleep(max(0, (start - datetime.now(UTC)).total_seconds()))
        for index, (kind, _) in enumerate(history):
            record(lab, "operator-fanout", case, index, kind, datetime.now(UTC))
        observed = fresh_sign_in(
            provider_sign_in=lambda **fields: collector.sign_in(username=TEST_USER, password=password, **fields),
            action="REMOTE_ACCESS",
        )
        assert observed.otp_binding is not None and observed.signal is not None
        evaluation, with_approval = collector.evaluate_sign_in(observed, app, headers=collector_headers)
        assert evaluation is not None and evaluation.status_code == 200
        assert evaluation.json()["session"]["decision"] == "STEP_UP"
        assert with_approval == "needs_evidence"
        journal = lab.service.path.read_bytes()
        revoked = app.post(f"{route}/revoke", headers=approver_headers, json={"reason": "Fixture drill ended"})
        revoked.raise_for_status()
        replay, after_revocation = collector.evaluate_sign_in(observed, app, headers=collector_headers)
        assert replay is not None and replay.status_code == 200 and replay.json()["duplicate"]
        assert after_revocation == "confirmed"
        assert lab.service.path.read_bytes() == journal
    return {"keycloak_otp_verified": True, "prior_scope_denials": len(history),
            "with_operator_approval": with_approval, "after_revocation": after_revocation,
            "access_decision": "STEP_UP", "collector_replay_duplicate": True,
            "policy_journal_changed": False}


def verify_remote_analysis(root, lab, settings, collector, observed, policy_client, headers):
    from app import main
    from app.analyzers import RuleBasedAnalyzer
    from app.services.audit import AuditStore

    audit = AuditStore(root / "verified-remote-analysis.jsonl")
    with (
        patch.object(main, "get_settings", return_value=settings),
        patch.object(main, "get_analyzer", RuleBasedAnalyzer),
        patch.object(main, "zero_trust_operations", lab.service),
        patch.object(main, "audit_store", audit),
        TestClient(main.app) as analysis_client,
    ):
        def dispatch(request):
            client = policy_client if request.url.path.startswith("/zero-trust/") else analysis_client
            return client.request(
                request.method,
                request.url.path,
                content=request.content,
                headers={key: val for key, val in request.headers.items() if key != "host"},
            )

        with httpx.Client(
            base_url="http://testserver", transport=httpx.MockTransport(dispatch)
        ) as gateway:
            policy, result = collector.analyze_remote_sign_in(observed, gateway, headers=headers)

    snapshot = result.verification_context
    assert policy.session.decision == snapshot["session"]["decision"] == "DENY"
    assert not policy.grant_token and not policy.duplicate
    assert snapshot["signal"]["mfa_observation"] == "success"
    assert "RESOURCE_SCOPE_DENIED" in snapshot["session"]["reason_codes"]
    assert result.assessment.requires_human_review
    assert result.assessment.violation_type == "ACCESS_POLICY_VIOLATION"
    saved = audit.get(observed.event.event_id, lab.principal.tenant_id)
    assert saved is not None and saved.verification_context == snapshot
    return {"policy_decision": snapshot["session"]["decision"], "mfa_observation": "success",
            "classification": result.assessment.violation_type.value, "audit_verified": True}


def verify(
    base, root, password, otp_seed, admin_password, authority_secret, *, stop_provider,
    ato_residual=None, device_lifecycle=False, login_detection=False, dashboard_recovery=False, dashboard_browser=None,
    operator_fanout=False, web_access_evidence=False,
):
    issuer = f"{base}/realms/{REALM}"
    metadata_url = issuer + "/.well-known/openid-configuration"
    device_review = None
    login_review = None
    operator_fanout_result = None
    with httpx.Client(trust_env=False, timeout=8) as client:
        for _ in range(210):
            try:
                metadata = client.get(metadata_url)
                if metadata.is_success:
                    break
            except httpx.TransportError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Keycloak discovery did not become ready")
        assert metadata.json()["issuer"] == issuer
        token_url = issuer + "/protocol/openid-connect/token"

        def token(**fields):
            return client.post(token_url, data={"client_id": CLIENT_ID, **fields})

        provision_authority_reader(client, base, admin_password)
        settings = Settings(
            _env_file=None,
            app_environment="test",
            auth_mode="oidc",
            oidc_issuer=issuer,
            oidc_audience=CLIENT_ID,
            oidc_jwks_url=issuer + "/protocol/openid-connect/certs",
        )
        lab = LocalSessionAnalysisLab(root / "gateway")
        collector = LocalKeycloakEvidenceCollector(lab, settings, client)

        def sign_in(**fields):
            return collector.sign_in(username=TEST_USER, password=password, **fields)

        previous_otp = None

        def fresh_sign_in(*, provider_sign_in=sign_in, **fields):
            nonlocal previous_otp
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                instant = time.time()
                otp = fixture_otp(otp_seed, unix_time=instant)
                if otp != previous_otp and 1 <= instant % 30 <= 27:
                    observed = provider_sign_in(otp=otp, **fields)
                    assert observed.response.status_code == 200, observed.response.status_code
                    previous_otp = otp
                    return observed
                time.sleep(0.25)
            raise RuntimeError("No fresh OTP window for local acceptance fixture")

        valid_otp = fixture_otp(otp_seed)
        wrong_otp = sign_in(otp=f"{(int(valid_otp) + 1) % 1_000_000:06d}")
        missing_otp = sign_in()
        repeated_missing_otp = sign_in()
        for rejected in (wrong_otp, missing_otp, repeated_missing_otp):
            assert rejected.response.status_code == 400 and rejected.signal is not None
            assert rejected.signal.event.auth_context.authentication_result == "failure"
            assert rejected.signal.event.auth_context.mfa == "unknown"
        approved_otp = fresh_sign_in()
        assert approved_otp.response.status_code == 200 and approved_otp.signal is not None
        tokens = approved_otp.response.json()
        identity = security._decode_oidc_token(tokens["id_token"], settings)["sub"]

        gateway = FastAPI()
        gateway.state.oidc_live_authority = KeycloakLiveAuthority(
            issuer, AUTHORITY_CLIENT, authority_secret
        )
        gateway.include_router(zero_trust_router(lab.service))
        install_zero_trust_error_handlers(gateway)
        web_observer = None
        if web_access_evidence:
            web_observer = local_oidc_web_access.LocalWebAccessObserver(root / "web-access")
            gateway.add_middleware(
                RequestCaptureMiddleware, sink=web_observer, protected_access_only=True,
            )

        security._jwks_client.cache_clear()

        def headers(token_value):
            return {"Authorization": "Bearer " + token_value}

        analyst = headers(tokens["id_token"])
        with (
            patch.object(security, "get_settings", return_value=settings),
            TestClient(gateway, client=('127.0.0.1', 50000)) as app,
            ExitStack() as stack,
        ):
            protected_client = (
                stack.enter_context(local_keycloak_detection_acceptance.analysis_client(gateway, None))
                if web_observer is not None else app
            )

            def evaluate(authentication):
                signed = authentication.signal
                assert signed is not None
                response, disposition = collector.evaluate_sign_in(authentication, app, headers=analyst)
                assert response.status_code == 200, response.status_code
                return response.json(), disposition

            approved, approved_alert = evaluate(approved_otp)
            assert approved_alert == "cleared"
            assert approved["session"]["decision"] == "ALLOW" and approved["grant_token"]
            requested = {
                "session_id": approved["session"]["session_id"],
                "resource_id": "remote-read",
                "action": "READ",
                "grant_token": approved["grant_token"],
            }
            assert app.post("/zero-trust/protected-access", json=requested, headers=analyst).json()[
                "allowed"
            ]
            # Verify these short-lived signals before waiting for additional OTP windows.
            failed, failed_alert = evaluate(wrong_otp)
            missing, missing_alert = evaluate(missing_otp)
            assert failed_alert == missing_alert == "confirmed"
            for rejected in (failed, missing):
                assert rejected["session"]["decision"] == "DENY" and not rejected["grant_token"]
            redirect_signin = fresh_sign_in()
            otp_binding = redirect_signin.otp_binding
            assert otp_binding is not None and otp_binding.subject == identity
            login_history = fetch_login_history(
                client, issuer, fixture_admin_authorization(client, base, admin_password),
                client_id=CLIENT_ID, binding=otp_binding,
            )
            assert login_history["earlier_same_account_failures"] == 3
            assert login_history["earlier_same_account_successes"] == 1
            assert login_history["baseline_repeated_failure_warning"] is True
            assert login_history["candidate_repeated_failure_warning"] is False
            assert login_history["candidate_with_independent_hard_alert"] is True
            assert redirect_signin.signal.event.auth_context.mfa == "success"
            verified_otp_with_change = assess_login(
                warning=login_history["candidate_repeated_failure_warning"],
                success=login_history["verified_session_match"],
                environment_change=True,
                factor=Factor.VERIFIED,
            )
            provider_error = wrong_otp.signal.event.auth_context
            assert provider_error.authentication_result == "failure" and provider_error.mfa == "unknown"
            failed_login = assess_login(warning=True, success=False, environment_change=True)
            assert verified_otp_with_change.takeover is Takeover.REVIEW
            assert failed_login.repeated_failure_warning and failed_login.takeover is Takeover.NO_SIGNAL
            redirect_tokens = redirect_signin.response.json()
            redirect_caller = headers(redirect_tokens["id_token"])
            redirect_session, redirect_alert = evaluate(redirect_signin)
            assert redirect_alert == "cleared" and redirect_session["grant_token"]
            redirect_grant = ProtectedAccessRequest(
                session_id=redirect_session["session"]["session_id"],
                resource_id="remote-read",
                action="READ",
                grant_token=redirect_session["grant_token"],
            )
            redirect_lab = local_oidc_redirect_lab.mount(
                gateway, root / "web", lab.service, redirect_grant, otp_binding
            )
            redirect_path = local_oidc_redirect_lab.ROUTE + "/continue"
            same_role_refresh = token(
                grant_type="refresh_token", refresh_token=redirect_tokens["refresh_token"]
            )
            assert same_role_refresh.status_code == 200
            refreshed_redirect = app.post(
                redirect_path, headers=headers(same_role_refresh.json()["id_token"]), follow_redirects=False
            )
            assert refreshed_redirect.status_code == 403
            assert refreshed_redirect.json()["detail"] == "Verified OTP for this token is required"
            assert "redirect" not in local_oidc_redirect_lab.receipt(redirect_lab, refreshed_redirect)
            web_redirect = app.post(redirect_path, headers=redirect_caller, follow_redirects=False)
            local_oidc_redirect_lab.verify_success(
                redirect_lab, web_redirect, lab.service, redirect_grant, otp_binding, redirect_session["session"]["version"]
            )
            reused_redirect = app.post(redirect_path, headers=redirect_caller, follow_redirects=False)
            assert reused_redirect.status_code == 403
            assert "redirect" not in local_oidc_redirect_lab.receipt(redirect_lab, reused_redirect)
            if web_observer is not None:
                local_oidc_web_access.exercise(
                    web_observer, protected_client, lab, redirect_signin, redirect_caller,
                    web_identity_digest([issuer, TENANT, identity, otp_binding.session]),
                )
            out_of_scope = fresh_sign_in(action="REMOTE_ACCESS")
            verified_remote_analysis = verify_remote_analysis(
                root, lab, settings, collector, out_of_scope, app, analyst,
            )
            scope_alert = submit_auth_alert_triage(
                app, out_of_scope.event, out_of_scope.signal, headers=analyst,
            )
            assert scope_alert == "confirmed"
            if operator_fanout:
                operator_fanout_result = verify_operator_fanout(root, settings, client, password, fresh_sign_in)
            if ato_residual is not None:
                review_binding = otp_binding
                review_token = redirect_tokens["id_token"]
                revoke_session = None
                if device_lifecycle:
                    review_binding = out_of_scope.otp_binding
                    assert review_binding is not None and review_binding.session != otp_binding.session
                    review_token = out_of_scope.response.json()["id_token"]

                    def revoke_session():
                        session = quote(review_binding.session, safe="")
                        response = client.delete(
                            f"{base}/admin/realms/{REALM}/sessions/{session}",
                            headers=fixture_admin_authorization(client, base, admin_password),
                        )
                        assert response.status_code == 204, response.status_code
                        return response.status_code

                device_review = local_ato_device_acceptance.exercise(
                    root / "ato-device", settings=settings, binding=review_binding,
                    token=review_token, other_token=tokens["id_token"],
                    authority=gateway.state.oidc_live_authority,
                    pattern_report=read(ato_residual), warning=login_history["candidate_repeated_failure_warning"],
                    revoke_session=revoke_session,
                )
                device_review["residual_report_sha256"] = fingerprint(ato_residual)
            authorization = fixture_admin_authorization(client, base, admin_password)
            if device_lifecycle:
                sessions = client.get(
                    f"{base}/admin/realms/{REALM}/users/{identity}/sessions", headers=authorization
                )
                sessions.raise_for_status()
                active = {row["id"] for row in sessions.json()}
                assert review_binding.session not in active
                assert approved_otp.otp_binding.session in active and otp_binding.session in active
                device_review["device_lifecycle"]["keycloak_session_revocation"]["other_sessions_retained"] = 2
            roles = f"{base}/admin/realms/{REALM}/roles"
            mappings = f"{base}/admin/realms/{REALM}/users/{identity}/role-mappings/realm"
            entries = {}
            for role in ("analyst", "viewer"):
                response = client.get(f"{roles}/{role}", headers=authorization)
                response.raise_for_status()
                entries[role] = response.json()
            role_removal = client.request(
                "DELETE", mappings, headers=authorization, json=[entries["analyst"]]
            )
            assert role_removal.status_code == 204
            app_path = "/zero-trust/protected-access"
            old_role = protected_client.post(app_path, json=requested, headers=analyst)
            assert old_role.status_code == 401
            assert old_role.json()["detail"] == "Caller roles changed since token issuance"
            if web_observer is not None:
                web_observer.check("stale_provider_roles", old_role, lab.service, requested)
            web_old_role = app.post(redirect_path, headers=redirect_caller, follow_redirects=False)
            assert web_old_role.status_code == 401
            assert web_old_role.json()["detail"] == "Caller roles changed since token issuance"
            assert "redirect" not in local_oidc_redirect_lab.receipt(redirect_lab, web_old_role)
            assert (
                client.post(mappings, headers=authorization, json=[entries["viewer"]]).status_code
                == 204
            )
            refresh = token(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
            assert refresh.status_code == 200, refresh.status_code
            viewer = headers(refresh.json()["id_token"])
            downgraded = protected_client.post(app_path, json=requested, headers=viewer)
            assert downgraded.status_code == 403
            assert downgraded.json()["detail"] == "Insufficient role for this operation"
            if web_observer is not None:
                web_observer.check("insufficient_current_role", downgraded, lab.service, requested)
            web_viewer = app.post(redirect_path, headers=viewer, follow_redirects=False)
            assert web_viewer.status_code == 403
            assert web_viewer.json()["detail"] == "Insufficient role for this operation"
            assert "redirect" not in local_oidc_redirect_lab.receipt(redirect_lab, web_viewer)

            logout = client.post(
                f"{base}/admin/realms/{REALM}/users/{identity}/logout", headers=authorization
            )
            assert logout.status_code == 204
            assert (
                token(
                    grant_type="refresh_token", refresh_token=refresh.json()["refresh_token"]
                ).status_code
                == 400
            )
            blocked = protected_client.post(app_path, json=requested, headers=viewer)
            assert blocked.status_code == 401
            assert blocked.json()["detail"] == "Caller session is no longer active"
            if web_observer is not None:
                web_observer.check("ended_provider_session", blocked, lab.service, requested)
            web_after_logout = app.post(redirect_path, headers=redirect_caller, follow_redirects=False)
            assert web_after_logout.status_code == 401
            assert web_after_logout.json()["detail"] == "Caller session is no longer active"
            assert "redirect" not in local_oidc_redirect_lab.receipt(redirect_lab, web_after_logout)
            if login_detection:
                holdout_admin = fixture_admin_authorization(client, base, admin_password)

                def acquire(case, *, lookup=False, invalid_otp=False):
                    username = local_keycloak_detection_acceptance.username(case)
                    if lookup:
                        observed = client.get(
                            f"{base}/admin/realms/{REALM}/users", headers=holdout_admin,
                            params={"username": username, "exact": "true"},
                        )
                        observed.raise_for_status()
                        account, = observed.json()
                        assert account["username"] == username
                        return account["id"]
                    instant = time.time()
                    while not 1 <= instant % 30 <= 27:
                        time.sleep(0.25)
                        instant = time.time()
                    otp = fixture_otp(otp_seed + username, unix_time=instant)
                    if invalid_otp:
                        otp = f"{(int(otp) + 1) % 1_000_000:06d}"
                    return collector.sign_in(username=username, password=password, otp=otp, action="LOGIN")

                login_review = local_keycloak_detection_acceptance.exercise(
                    root / "login-detection", acquire=acquire, settings=settings,
                    authority=gateway.state.oidc_live_authority, tenant=TENANT,
                    dashboard_recovery=dashboard_recovery, dashboard_browser=dashboard_browser,
                )
        security._jwks_client.cache_clear()
        collector_key = secrets.token_urlsafe(32)
        collector_settings = Settings(
            _env_file=None, app_environment="test", auth_mode="api_key",
            api_key_sha256=hashlib.sha256(collector_key.encode()).hexdigest(),
            api_key_subject=lab.principal.subject, api_key_tenant_id=lab.principal.tenant_id,
            api_key_roles="analyst",
        )
        collector_headers = {"X-API-Key": collector_key}
        with patch.object(security, "get_settings", return_value=collector_settings), TestClient(gateway) as app:
            cancelled_event = collector.attempts.open("cancel-before-auth-" + uuid4().hex)
            receipt, disposition = collector.check_readiness_for_triage(
                cancelled_event.event_id, app, headers=collector_headers,
            )
            assert receipt is None and disposition == "needs_evidence"
            cancelled_receipt, cancelled_alert = collector.cancel_before_authentication(
                cancelled_event.event_id, app, headers=collector_headers,
            )
            assert cancelled_alert == "cleared"
            stop_provider()
            unavailable_event = collector.attempts.open("outage-before-auth-" + uuid4().hex)
            unavailable_receipt, unavailable_alert = collector.check_readiness_for_triage(
                unavailable_event.event_id, app, headers=collector_headers,
            )
            assert unavailable_receipt is not None and unavailable_receipt.outcome == "upstream_unavailable"
            assert unavailable_alert == "cleared"
            assert submit_auth_alert_triage(app, unavailable_event, cancelled_receipt,
                                            headers=collector_headers) == "needs_evidence"
    return {
        "image": IMAGE,
        "verified_remote_analysis": verified_remote_analysis,
        "alert_triage": {
            "approved_mfa_and_scope": approved_alert,
            "denied_scope": scope_alert,
            "rejected_otp_request": failed_alert,
            "missing_otp_request": missing_alert,
            "pre_auth_cancelled": cancelled_alert,
            "pre_auth_outage": unavailable_alert,
            "cross_attempt_receipt": "needs_evidence",
        },
        "mfa_correct": 200,
        "mfa_wrong": 400,
        "mfa_missing": 400,
        "allowed_read": True,
        "remote_out_of_scope": "DENY",
        "failed_mfa_policy": failed["session"]["decision"],
        "failed_mfa_observation": "unknown",
        "pre_auth_outage_probe": "actual stopped loopback provider",
        "failed_mfa_grant": False,
        "downgraded_role": 403,
        "role_removal": role_removal.status_code,
        "logout": 204,
        "refresh_after_logout": 400,
        "old_token_after_role_removal": old_role.status_code,
        "token_after_provider_logout": blocked.status_code,
        "oidc_web_redirect": {
            "verified_otp_redirect": web_redirect.status_code,
            "evidence_state": "consistent",
            "refreshed_token_without_exact_otp_binding": refreshed_redirect.status_code,
            "consumed_redirect_grant": reused_redirect.status_code,
            "old_role": web_old_role.status_code,
            "downgraded_role": web_viewer.status_code,
            "after_logout": web_after_logout.status_code,
            "denied_redirect_receipts": 0,
        },
        "authority_mode": "read-only provider checks on each request",
        "login_history_review": login_history,
        "account_takeover_triage": {
            "environment_change_is_controlled_input": True,
            "verified_otp_with_unknown_device": verified_otp_with_change.takeover.value,
            "ambiguous_provider_error_factor": provider_error.mfa,
            "failed_login_retained_warning": failed_login.repeated_failure_warning,
            "failed_login_takeover": failed_login.takeover.value,
        },
        "ato_device_review": device_review,
        **({"web_access_evidence": web_observer.report()} if web_observer is not None else {}),
        **({"verified_login_holdout": login_review} if login_review is not None else {}),
        **({"operator_fanout_approval": operator_fanout_result} if operator_fanout_result is not None else {}),
        "manual_revocation_file": False,
        "finished_at": datetime.now(UTC).isoformat(),
        "paid_api_calls": 0,
    }


def run(
    output, *, ato_residual=None, device_lifecycle=False, login_detection=False,
    dashboard_recovery=False, dashboard_browser=None, operator_fanout=False, web_access_evidence=False,
):
    if device_lifecycle and ato_residual is None:
        raise ValueError("device lifecycle requires an ATO residual report")
    if dashboard_browser is not None and not dashboard_recovery:
        raise ValueError("dashboard browser requires the dashboard recovery test")
    login_detection = login_detection or dashboard_recovery
    name = f"zt-keycloak-{uuid4().hex[:12]}"
    password, admin_password = secrets.token_urlsafe(28), secrets.token_urlsafe(28)
    otp_seed = secrets.token_hex(20)
    authority_secret = secrets.token_urlsafe(32)
    with TemporaryDirectory(prefix="zt-keycloak-") as directory:
        root = Path(directory)
        imports = root / "imports"
        imports.mkdir()
        write(imports / f"{REALM}-realm.json", realm(
            password, otp_seed, authority_secret, login_detection=login_detection, dashboard_recovery=dashboard_recovery,
        ))
        docker(
            "run",
            "-d",
            "--rm",
            "--pull=never",
            "--name",
            name,
            "--publish",
            "127.0.0.1::8080",
            "--mount",
            f"type=bind,source={imports},target=/opt/keycloak/data/import,readonly",
            "--env",
            f"KC_BOOTSTRAP_ADMIN_USERNAME={ADMIN}",
            "--env",
            f"KC_BOOTSTRAP_ADMIN_PASSWORD={admin_password}",
            "--env",
            "JAVA_OPTS_APPEND=-XX:ActiveProcessorCount=4",
            IMAGE,
            "start-dev",
            "--import-realm",
        )
        stopped = False

        def stop_provider():
            nonlocal stopped
            if not stopped:
                docker("stop", "--time", "12", name)
                stopped = True

        try:
            mapping = docker("port", name, "8080/tcp")
            if not re.fullmatch(r"127\.0\.0\.1:\d{1,5}", mapping):
                raise RuntimeError("unexpected Keycloak endpoint")
            report = verify(
                f"http://{mapping}",
                root,
                password,
                otp_seed,
                admin_password,
                authority_secret,
                stop_provider=stop_provider,
                ato_residual=ato_residual,
                device_lifecycle=device_lifecycle,
                login_detection=login_detection,
                dashboard_recovery=dashboard_recovery,
                dashboard_browser=dashboard_browser,
                operator_fanout=operator_fanout,
                web_access_evidence=web_access_evidence,
            )
        finally:
            try:
                stop_provider()
            except RuntimeError:
                if name in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
                    raise
        write(output, {**report, "container_removed": True})
        print(json.dumps(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ato-residual", type=Path)
    parser.add_argument("--device-lifecycle", action="store_true", help="include device transitions and targeted Keycloak session revocation")
    parser.add_argument("--login-detection", action="store_true", help="run the independent verified-login application holdout")
    parser.add_argument("--dashboard-recovery", action="store_true", help="verify held login replay through live dashboard and Prometheus")
    parser.add_argument("--dashboard-browser", type=Path, help="also approve in a headless browser at this Chrome/Chromium path")
    parser.add_argument("--operator-fanout", action="store_true", help="verify operator approval and withdrawal with a real OTP observation")
    parser.add_argument("--web-access-evidence", action="store_true", help="compare request-bound protected web access evidence")
    args = parser.parse_args()
    run(args.output, ato_residual=args.ato_residual, device_lifecycle=args.device_lifecycle,
        login_detection=args.login_detection, dashboard_recovery=args.dashboard_recovery, dashboard_browser=args.dashboard_browser,
        operator_fanout=args.operator_fanout, web_access_evidence=args.web_access_evidence)
