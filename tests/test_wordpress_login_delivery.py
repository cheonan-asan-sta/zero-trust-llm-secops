import hashlib
import json
from datetime import UTC, datetime, timedelta
from time import time

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import main, security
from app.config import Settings
from app.services.login_delivery import LoginDeliveryIdentity
from app.services.login_delivery_spool import LoginRetryPolicy
from app.services.sqlite_audit import SQLiteAuditStore
from app.services.wordpress_login_evidence import WordPressLoginTrust
from scripts.wordpress_login_collector import TARGET, WordPressLoginCollector

KEY = "wordpress-test-service"


@pytest.fixture
def local_api(tmp_path, monkeypatch):
    now = datetime.now(UTC)
    signing = Ed25519PrivateKey.generate()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(
        WordPressLoginTrust(
            tenant_id="local",
            collector_subject="wp-collector",
            active_from=now - timedelta(minutes=5),
            active_until=now + timedelta(minutes=5),
            public_key_pem=signing.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode(),
        ).model_dump_json(),
        encoding="utf-8",
    )
    settings = Settings(
        _env_file=None,
        app_environment="test",
        auth_mode="api_key",
        analyzer_mode="rule",
        api_key_sha256=hashlib.sha256(KEY.encode()).hexdigest(),
        api_key_subject="wp-collector",
        wordpress_login_trust_path=trust_path,
    )
    store = SQLiteAuditStore(tmp_path / "audit.sqlite3")
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(security, "get_settings", lambda: settings)
    monkeypatch.setattr(main, "audit_store", store)
    with TestClient(
        main.app,
        base_url="http://127.0.0.1:8081",
        headers={"X-API-Key": KEY},
    ) as client:
        yield client, signing, store, settings


def log_row(request_id, clock, *, status=503, outcome="accepted"):
    end = int(clock * 1000) - 50
    access = {
        "request_id": request_id,
        "method": "POST",
        "route": TARGET,
        "status": status,
        "start_ms": end - 20,
        "end_ms": end,
        "ordinary_form": True,
    }
    auth = {"request_id": request_id, "outcome": outcome, "at_ms": end - 10}
    error = {"request_id": request_id, "at_ms": end - 5, "reason": "post_auth_service_failure"}
    return access, auth, error


def write_logs(root, access, auth, errors):
    paths = tuple(root / f"log{n}" for n in range(3))
    for path, rows in zip(paths, (access, auth, errors), strict=True):
        prefix = "[example] PHP Warning:  ZT_LOGIN_FAULT " if path == paths[2] else ""
        path.write_text("".join(prefix + json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return paths


def collector(client, root, signing, *, clock=time):
    return WordPressLoginCollector(
        client,
        root / "wp.sqlite3",
        tenant="local",
        subject="wp-collector",
        signing_key=signing,
        retry_policy=LoginRetryPolicy(base_delay=0.01, max_delay=0.1, success_interval=0),
        clock=clock,
    )


def send(api, body):
    return api.post("/analysis/login-delivery", json=body.model_dump(mode="json"))


def test_delayed_auth_and_sender_restart_use_one_durable_delivery(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    request_id = "1" * 32
    access, auth, fault = log_row(request_id, now)
    paths = write_logs(tmp_path, [access], [], [fault])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*paths) == 0
    paths = write_logs(tmp_path, [access], [auth], [fault])
    assert service.collect(*paths) == 1
    pending = service.spool.peek(now=now)
    assert pending.wordpress_evidence.outcome == "service_fault_after_authentication"

    def unreachable(request):
        return httpx.Response(503, request=request)

    with httpx.Client(
        base_url=str(api.base_url), transport=httpx.MockTransport(unreachable)
    ) as offline:
        offline_collector = collector(offline, tmp_path, signing, clock=lambda: now)
        assert offline_collector.flush_pending() == 0
    assert store.integrity()["verified_lines"] == 0

    recovered = collector(api, tmp_path, signing, clock=lambda: now + 1)
    assert recovered.flush_pending() == 1
    result = store.login_delivery(LoginDeliveryIdentity.from_request(pending).analysis_id)
    assert result.wordpress_login_review.disposition == "service_fault_after_authentication"
    assert result.wordpress_login_review.request_id == request_id
    assert recovered.collect(*paths) == 0
    assert send(api, pending).json()["duplicate"] is True
    assert store.integrity()["verified_lines"] == 1


def test_missing_duplicate_and_expired_evidence_retains_review(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    during = log_row("2" * 32, now - 8)
    duplicate = log_row("3" * 32, now - 8)
    expired = log_row("4" * 32, now - 31, status=200, outcome="policy_denied")
    write_logs(
        tmp_path,
        [during[0], duplicate[0], expired[0]],
        [duplicate[1], duplicate[1], expired[1]],
        [during[2], duplicate[2]],
    )
    service = collector(api, tmp_path, signing, clock=lambda: now)
    paths = tuple(tmp_path / f"log{n}" for n in range(3))
    assert service.collect(*paths) == 3
    assert service.flush_pending() == 3
    for key, expected in (("2", "missing"), ("3", "missing"), ("4", "expired")):
        response = api.get(f"/results/wp-login-{key * 32}")
        assert response.status_code == 200
        review = response.json()["wordpress_login_review"]
        assert review["disposition"] == "review" and review["evidence_state"] == expected
        assert response.json()["assessment"]["requires_human_review"]
    assert store.integrity()["verified_lines"] == 3
    late = write_logs(
        tmp_path,
        [during[0], duplicate[0], expired[0]],
        [during[1], duplicate[1], duplicate[1], expired[1]],
        [during[2], duplicate[2]],
    )
    assert service.collect(*late) == 0
    assert service.flush_pending() == 0


def test_policy_denial_is_reviewed_and_wrong_signature_never_falls_back(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    access, auth, _ = log_row("5" * 32, now, status=200, outcome="policy_denied")
    paths = write_logs(tmp_path, [access], [auth], [])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*paths) == 1
    pending = service.spool.peek(now=now)
    tampered = pending.model_copy(
        update={
            "wordpress_evidence": pending.wordpress_evidence.model_copy(
                update={"outcome": "invalid"}
            )
        }
    )
    assert send(api, tampered).status_code == 401
    assert store.integrity()["verified_lines"] == 0
    assert service.flush_pending() == 1
    result = store.login_delivery(LoginDeliveryIdentity.from_request(pending).analysis_id)
    assert result.wordpress_login_review.disposition == "policy_denied"
    assert result.assessment.requires_human_review


def test_wordpress_delivery_is_denied_without_local_trust(local_api, tmp_path):
    api, signing, store, settings = local_api
    now = time()
    access, auth, _ = log_row("6" * 32, now, status=302)
    paths = write_logs(tmp_path, [access], [auth], [])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*paths) == 1
    settings.app_environment = "production"
    assert send(api, service.spool.peek(now=now)).status_code == 401
    assert store.integrity()["verified_lines"] == 0


def test_lost_response_after_commit_retries_without_duplicate_audit(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    access, auth, _ = log_row("7" * 32, now, status=200, outcome="policy_denied")
    paths = write_logs(tmp_path, [access], [auth], [])

    def commit_and_disconnect(request):
        response = api.post(
            request.url.path,
            content=request.content,
            headers={"Content-Type": request.headers["Content-Type"]},
        )
        assert response.status_code == 200 and not response.json()["duplicate"]
        raise httpx.ReadError("response lost after commit", request=request)

    with httpx.Client(
        base_url=str(api.base_url),
        transport=httpx.MockTransport(commit_and_disconnect),
    ) as interrupted:
        service = collector(interrupted, tmp_path, signing, clock=lambda: now)
        assert service.collect(*paths) == 1
        assert service.flush_pending() == 0
        assert service.spool.next_attempt() is not None
    assert store.integrity()["verified_lines"] == 1

    retry = collector(api, tmp_path, signing, clock=lambda: now + 1)
    assert retry.flush_pending() == 1
    assert retry.spool.next_attempt() is None
    assert store.integrity()["verified_lines"] == 1


def test_seen_capture_skips_signing_but_rejects_changed_access(local_api, tmp_path, monkeypatch):
    from app.services.collector_spool import SpoolConflict
    from scripts import wordpress_login_collector

    api, signing, _, _ = local_api
    now = time()
    access, auth, fault = log_row("8" * 32, now)
    paths = write_logs(tmp_path, [access], [auth], [fault])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*paths) == 1

    def unexpected_sign(*_args):
        pytest.fail("already queued request should not be signed again")

    monkeypatch.setattr(wordpress_login_collector, "sign_evidence", unexpected_sign)
    assert service.collect(*paths) == 0
    paths = write_logs(tmp_path, [{**access, "status": 200}], [auth], [fault])
    with pytest.raises(SpoolConflict, match="capture changed"):
        service.collect(*paths)
    assert service.spool.peek(now=now).wordpress_evidence.http_status == 503


def test_conflicting_wordpress_batch_rolls_back_queue_and_capture_markers(local_api, tmp_path):
    from app.services.collector_spool import SpoolConflict
    from app.zero_trust_models import LoginDeliveryRequest
    from scripts.wordpress_login_collector import create_event

    api, signing, _, _ = local_api
    now = time()
    access, _, _ = log_row("9" * 32, now)
    submission = LoginDeliveryRequest(
        tenant_id="local",
        collector_subject="wp-collector",
        event=create_event(access),
    )
    spool = collector(api, tmp_path, signing, clock=lambda: now).spool
    same = (submission, "a" * 64)
    conflict = (submission, "b" * 64)
    with pytest.raises(SpoolConflict, match="capture changed"):
        spool.enqueue_wordpress_batch([same, conflict], now=now)
    assert spool.peek(now=now) is None
    assert spool.wordpress_capture_digests([submission.event.event_id]) == {}
    assert spool.enqueue_wordpress_batch([same, same], now=now) == 1
    assert spool.peek(now=now) == submission


def test_verified_same_account_repeat_is_reviewed_without_using_other_accounts(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    shared, separate = "a" * 64, "b" * 64
    inputs = [
        ("a", now - 70, shared),
        ("b", now - 5, shared),
        ("c", now - 4, separate),
        ("d", now - 3, shared),
        ("e", now, shared),
    ]
    samples = []
    for prefix, at, account in inputs:
        access, auth, _ = log_row(prefix * 32, at, status=200, outcome="invalid")
        samples.append((access, {**auth, "account_key": account}))
    paths = write_logs(tmp_path, [a for a, _ in samples], [b for _, b in samples], [])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*paths) == len(samples)
    assert service.flush_pending() == len(samples)
    for prefix, _, _ in inputs:
        event = store.get(f"wp-login-{prefix * 32}")
        assert event.wordpress_login_review.disposition == (
            "repeated_invalid" if prefix == "e" else "invalid" if prefix != "a" else "review"
        )
        if prefix == "e":
            assert event.assessment.requires_human_review
    assert service.collect(*paths) == 0


def test_identical_overlap_after_rotation_does_not_lose_or_duplicate_failure(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    first, second, third = [
        log_row(prefix * 32, now - offset, status=200, outcome="invalid")
        for prefix, offset in (("a", 5), ("b", 3), ("c", 0))
    ]
    for _, auth, _ in (first, second, third):
        auth["account_key"] = "d" * 64
    active = tmp_path / "active"
    active.mkdir()
    previous = tmp_path / "retained"
    previous.mkdir()
    original = collector(api, tmp_path, signing, clock=lambda: now)
    assert original.collect(*write_logs(active, [first[0]], [first[1]], [])) == 1
    assert original.flush_pending() == 1

    # The second auth record arrived after its access log rotated. The first has overlapping copies.
    old_logs = write_logs(previous, [first[0], second[0]], [first[1]], [])
    new_logs = write_logs(active, [first[0], third[0]], [first[1], second[1], third[1]], [])
    restarted = collector(api, tmp_path, signing, clock=lambda: now)
    assert restarted.collect(*new_logs, previous_logs=old_logs) == 2
    assert restarted.flush_pending() == 2
    result = store.get("wp-login-" + "c" * 32)
    assert result.wordpress_login_review.disposition == "repeated_invalid"
    assert restarted.collect(*new_logs, previous_logs=old_logs) == 0
    assert store.integrity()["verified_lines"] == 3


def test_conflicting_auth_across_rotation_remains_unverified(local_api, tmp_path):
    api, signing, store, _ = local_api
    now = time()
    access, auth, _ = log_row("d" * 32, now - 6, status=200, outcome="invalid")
    previous = tmp_path / "retained"
    previous.mkdir()
    old_logs = write_logs(previous, [access], [auth], [])
    new_logs = write_logs(tmp_path, [access], [{**auth, "outcome": "policy_denied"}], [])
    service = collector(api, tmp_path, signing, clock=lambda: now)
    assert service.collect(*new_logs, previous_logs=old_logs) == 1
    assert service.flush_pending() == 1
    result = store.get("wp-login-" + "d" * 32)
    assert result.wordpress_login_review.evidence_state == "missing"
    assert result.assessment.requires_human_review
    assert store.integrity()["verified_lines"] == 1


@pytest.mark.parametrize("outcome", ["accepted", "service_fault_after_authentication"])
def test_legacy_advisory_retains_independent_alerts_and_needs_account_binding(outcome):
    from scripts.evaluate_wordpress_login_holdout import merge_login_advisory

    assert merge_login_advisory(True, False, outcome, True, False) is False
    assert merge_login_advisory(True, True, outcome, True, False) is True
    assert merge_login_advisory(True, False, outcome, True, True) is True
    assert merge_login_advisory(True, False, outcome, False, False) is True
    assert merge_login_advisory(True, False, "invalid", True, False) is True
    assert merge_login_advisory(False, False, "repeated_invalid", True, False) is True
