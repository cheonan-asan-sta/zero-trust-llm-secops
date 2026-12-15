"""Collect local WordPress access/auth/error records into the durable analysis queue."""

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import time
from bisect import bisect_left
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from app.models import SecurityEvent
from app.services.collector_spool import SpoolConflict
from app.services.login_delivery_spool import WORDPRESS_CAPTURE_BATCH
from app.services.session_analysis_evidence import event_digest
from app.services.wordpress_login_evidence import canonical_evidence
from app.wordpress_login_models import (
    WORDPRESS_LOGIN_ID,
    WORDPRESS_LOGIN_RESOURCE,
    WordPressLoginEvidence,
)
from app.zero_trust_models import LoginDeliveryRequest
from scripts.login_delivery_spool import LoginDeliverySpool, LoginRetryPolicy
from scripts.login_queue_delivery import LoginQueueDelivery

LOGGER = logging.getLogger(__name__)
TARGET = "/wp-login.php"
MAX_CAPTURE_BYTES = 16 * 1024**2
MAX_LINES = 100_000
JOIN_WAIT_MS = 5_000
MAX_EVENT_MS = 4_102_444_800_000


def digest(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def records(path, *, php=False):
    rows = defaultdict(list)
    if path.is_symlink():
        raise ValueError("WordPress evidence source cannot be a symbolic link")
    try:
        with path.open("rb") as stream:
            body = stream.read(MAX_CAPTURE_BYTES + 1)
    except FileNotFoundError:
        return rows
    if len(body) > MAX_CAPTURE_BYTES or body.count(b"\n") > MAX_LINES:
        raise ValueError("rotate WordPress evidence logs before collecting")
    decoder = json.JSONDecoder()
    for line in body.split(b"\n")[:-1]:
        if php:
            _, delimiter, line = line.partition(b"PHP Warning:  ZT_LOGIN_FAULT ")
            if not delimiter:
                continue
        text = line.decode("utf-8")
        row, end = decoder.raw_decode(text)
        if not php and text[end:].strip():
            raise ValueError("unexpected trailing data in WordPress record")
        request_id = row.get("request_id") if isinstance(row, dict) else None
        if not isinstance(request_id, str) or not re.fullmatch(WORDPRESS_LOGIN_ID, request_id):
            raise ValueError("invalid source request ID")
        rows[request_id].append(row)
    return rows


def capture_records(path, previous, *, php=False):
    """Count identical copies across rotation once, preserving conflicting records for validation."""
    current = records(path, php=php)
    if previous is None:
        return current
    retained = records(previous, php=php)
    for request_id, rows in current.items():
        if retained[request_id] != rows:
            retained[request_id].extend(rows)
    return retained


def match_outcome(access, auth, errors):
    start, end = access["start_ms"], access["end_ms"]
    if len(auth) != 1 or len(errors) > 1 or access.get("ordinary_form") is not True:
        return None
    row = auth[0]
    when = row.get("at_ms")
    if (
        row.get("request_id") != access["request_id"]
        or type(when) is not int
        or not start <= when <= end
    ):
        return None
    status = access["status"]
    outcome = row.get("outcome")
    if errors:
        fault = errors[0]
        failed_at = fault.get("at_ms")
        if (
            fault.get("request_id") != access["request_id"]
            or type(failed_at) is not int
            or not when <= failed_at <= end
            or fault.get("reason") != "post_auth_service_failure"
            or status != 503
        ):
            return None
        return {
            "policy_denied": "policy_denied",
            "accepted": "service_fault_after_authentication",
        }.get(outcome)
    if (status, outcome) in {(200, "policy_denied"), (200, "invalid"), (302, "accepted")}:
        return outcome
    return None


def prior_invalid_counts(access_rows, auth_rows, errors, captured):
    """Count only earlier completed, matching known-account password failures."""
    completions = defaultdict(list)
    attempts = []
    for request_id, rows in access_rows.items():
        app = auth_rows.get(request_id, ())
        if len(rows) != 1 or len(app) != 1:
            continue
        access = rows[0]
        key = app[0].get("account_key")
        start, end = access.get("start_ms"), access.get("end_ms")
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"[a-f0-9]{64}", key)
            or access.get("method") != "POST"
            or access.get("route") != TARGET
            or type(start) is not int
            or type(end) is not int
            or not 0 <= end - start <= 10_000
            or match_outcome(access, app, errors.get(request_id, ())) != "invalid"
        ):
            continue
        prior_digest = captured.get(f"wp-login-{request_id}")
        if prior_digest is not None and prior_digest != digest(access):
            raise SpoolConflict("WordPress access capture changed after delivery")
        completions[key].append(end)
        attempts.append((request_id, key, start))
    for values in completions.values():
        values.sort()
    result = {}
    for request_id, key, start in attempts:
        times = completions[key]
        prior = bisect_left(times, start) - bisect_left(times, start - 60_000)
        if prior >= 2:
            result[request_id] = min(prior, 100)
    return result


def create_event(access):
    # Only origin-bound technical identities are recorded, never submitted usernames or cookies.
    return SecurityEvent.model_validate(
        {
            "event_id": f"wp-login-{access['request_id']}",
            "timestamp": datetime.fromtimestamp(access["start_ms"] / 1000, UTC),
            "action": "LOGIN",
            "user": {"user_id": "wordpress-local-login", "role": "unverified"},
            "device": {
                "device_id": "wordpress-local-gateway",
                "managed": False,
                "security_posture": "unknown",
            },
            "network": {"ip": "127.0.0.1", "location": "local-test"},
            "resource": {
                "resource_id": WORDPRESS_LOGIN_RESOURCE,
                "resource_type": "web-login",
                "sensitivity": "internal",
            },
            "auth_context": {"authentication_result": "unknown", "mfa": "unknown"},
            "behavior": {},
        }
    )


def sign_evidence(signing_key, event, access, auth, errors, outcome, *, prior_failures=None):
    issued = datetime.fromtimestamp(access["end_ms"] / 1000, UTC)
    proof = WordPressLoginEvidence(
        request_id=access["request_id"],
        event_digest_sha256=event_digest(event),
        records_sha256=digest([access, auth, errors]),
        http_status=access["status"],
        outcome=outcome,
        prior_failures_60s=prior_failures,
        issued_at=issued,
        expires_at=issued + timedelta(seconds=30),
        signature="A" * 86,
    )
    signature = (
        base64.urlsafe_b64encode(signing_key.sign(canonical_evidence(proof))).decode().rstrip("=")
    )
    return proof.model_copy(update={"signature": signature})


class WordPressLoginCollector(LoginQueueDelivery):
    def __init__(
        self,
        client,
        spool_path,
        *,
        tenant,
        subject,
        signing_key,
        retry_policy=None,
        clock=time.time,
    ):
        uri = urlsplit(str(client.base_url))
        if (
            uri.scheme not in {"http", "https"}
            or uri.hostname not in {"127.0.0.1", "::1", "localhost"}
            or uri.port is None
            or uri.username is not None
            or uri.password is not None
            or uri.path not in {"", "/"}
            or uri.query
            or uri.fragment
        ):
            raise ValueError("WordPress login analysis requires an explicit loopback origin")
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise TypeError("WordPress login sender requires an Ed25519 private key")
        self.analysis_client = client
        self.spool = LoginDeliverySpool(
            spool_path, origin=str(client.base_url), tenant_id=tenant, collector_subject=subject
        )
        self.retry_policy = retry_policy or LoginRetryPolicy()
        self.clock = clock
        self.signing_key = signing_key

    def collect(self, access_path, auth_path, errors_path, *, previous_logs=None):
        """Persist complete joins or preserve baseline after a bounded wait for late records."""
        previous_access, previous_auth, previous_errors = previous_logs or (None, None, None)
        access_rows, auth_rows, errors = (
            capture_records(access_path, previous_access),
            capture_records(auth_path, previous_auth),
            capture_records(errors_path, previous_errors, php=True),
        )
        captured = self.spool.wordpress_capture_digests(
            [f"wp-login-{request_id}" for request_id in access_rows]
        )
        failure_counts = prior_invalid_counts(access_rows, auth_rows, errors, captured)
        queued = 0
        batch = []
        for request_id, matches in access_rows.items():
            access = matches[0]
            start, end, status = (access.get(k) for k in ("start_ms", "end_ms", "status"))
            if (
                any(row != access for row in matches)
                or type(start) is not int
                or type(end) is not int
                or type(status) is not int
                or not 0 < start <= end < MAX_EVENT_MS
                or not 0 <= end - start <= 10_000
                or not 100 <= status <= 599
            ):
                raise ValueError("ambiguous or invalid WordPress access capture")
            if access.get("method") != "POST" or access.get("route") != TARGET:
                continue
            capture_digest = digest(access)
            earlier = captured.get(f"wp-login-{request_id}")
            if earlier is not None:
                if earlier != capture_digest:
                    raise SpoolConflict("WordPress access capture changed after delivery")
                continue
            age_ms = int(self.clock() * 1000) - end
            if age_ms < 0:
                continue
            auth, fault = auth_rows[request_id], errors[request_id]
            outcome = match_outcome(access, auth, fault) if len(matches) == 1 else None
            if outcome is None and age_ms < JOIN_WAIT_MS:
                continue
            event = create_event(access)
            proof = (
                sign_evidence(
                    self.signing_key,
                    event,
                    access,
                    auth,
                    fault,
                    outcome,
                    prior_failures=failure_counts.get(request_id),
                )
                if outcome
                else None
            )
            submission = LoginDeliveryRequest(
                tenant_id=self.spool.tenant_id,
                collector_subject=self.spool.collector_subject,
                event=event,
                wordpress_evidence=proof,
            )
            batch.append((submission, capture_digest))
            if len(batch) == WORDPRESS_CAPTURE_BATCH:
                queued += self.spool.enqueue_wordpress_batch(batch, now=self.clock())
                batch.clear()
        return queued + self.spool.enqueue_wordpress_batch(batch, now=self.clock())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("access", "auth", "errors", "queue", "signing_key"):
        parser.add_argument(name, type=Path)
    for name in ("origin", "tenant", "subject"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument(
        "--previous-logs", type=Path, nargs=3, metavar=("ACCESS", "AUTH", "ERRORS"),
        help="retained prior access, auth and error log segments in that order",
    )
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    if args.signing_key.is_symlink() or args.signing_key.stat().st_size > 4096:
        raise ValueError("invalid WordPress signing key file")
    key = load_pem_private_key(args.signing_key.read_bytes(), password=None)
    with httpx.Client(
        base_url=args.origin,
        headers={"X-API-Key": os.environ["WP_LOGIN_COLLECTOR_API_KEY"]},
        timeout=5,
        trust_env=False,
    ) as client:
        collector = WordPressLoginCollector(
            client, args.queue, tenant=args.tenant, subject=args.subject, signing_key=key
        )
        input_failed = False
        while True:
            collector.flush_pending()
            try:
                collector.collect(args.access, args.auth, args.errors, previous_logs=args.previous_logs)
            except (OSError, ValueError):
                if not args.follow:
                    raise
                if not input_failed:
                    LOGGER.warning(
                        "WordPress capture input rejected; queued delivery remains active"
                    )
                input_failed = True
            else:
                input_failed = False
                collector.flush_pending()
            if not args.follow:
                break
            time.sleep(1)


if __name__ == "__main__":
    main()
