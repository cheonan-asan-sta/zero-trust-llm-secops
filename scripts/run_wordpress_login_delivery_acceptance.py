"""Verify a real loopback WordPress login through a restarted sender and the live API."""

import argparse
import hashlib
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex
from time import monotonic, sleep

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.services.login_delivery_spool import LoginRetryPolicy
from app.services.sqlite_audit import SQLiteAuditStore
from app.services.wordpress_login_evidence import WordPressLoginTrust
from scripts.evaluate_local_remote_holdout import write
from scripts.run_wordpress_login_evidence import run_fixture
from scripts.wordpress_login_collector import WordPressLoginCollector

SUBJECT = "wordpress-local-collector"
TENANT = "local"


def local_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def analysis_api(root, port, env):
    log_path = root / "analysis-service.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
                "--no-access-log",
            ],
            stdout=log,
            stderr=log,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def wait_healthy(client):
    until = monotonic() + 24
    while monotonic() < until:
        try:
            if client.get("/health", timeout=1).status_code == 200:
                return
        except httpx.RequestError:
            pass
        sleep(0.15)
    raise RuntimeError("local WordPress analysis API did not become ready")


def delivery_environment(root):
    port = local_port()
    key = Ed25519PrivateKey.generate()
    api_key = token_hex(24)
    origin = f"http://127.0.0.1:{port}"
    now = datetime.now(UTC)
    trust = root / "wp-trust.json"
    trust.write_text(
        WordPressLoginTrust(
            tenant_id=TENANT,
            collector_subject=SUBJECT,
            active_from=now - timedelta(minutes=5),
            active_until=now + timedelta(minutes=10),
            public_key_pem=key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode(),
        ).model_dump_json(),
        encoding="utf-8",
    )
    audit = root / "wordpress-audit.sqlite3"
    env = dict(
        os.environ,
        APP_ENVIRONMENT="local",
        AUTH_MODE="api_key",
        ANALYZER_MODE="rule",
        API_KEY_SHA256=hashlib.sha256(api_key.encode()).hexdigest(),
        API_KEY_SUBJECT=SUBJECT,
        API_KEY_TENANT_ID=TENANT,
        API_KEY_ACCOUNTS_PATH="",
        AUDIT_BACKEND="sqlite",
        AUDIT_DB_PATH=str(audit),
        WORDPRESS_LOGIN_TRUST_PATH=str(trust),
        AUDIT_CHECKPOINT_PATH="",
        AUDIT_CHECKPOINT_SHA256="",
        ZERO_TRUST_DB_PATH=str(root / "policy.sqlite3"),
        CASE_LOG_PATH=str(root / "cases.jsonl"),
        OUTBOX_LOG_PATH=str(root / "outbox.jsonl"),
    )
    for field in ("API_KEY_ACCOUNTS_PATH", "AUDIT_CHECKPOINT_PATH", "AUDIT_CHECKPOINT_SHA256"):
        env.pop(field, None)
    sources = (
        root / "zt-login-access.jsonl",
        root / "zt-login-auth.jsonl",
        root / "zt-login-php-error.log",
    )
    queue = root / "wordpress-queue.sqlite3"
    return port, key, api_key, origin, audit, env, sources, queue


def run_delivery(root, observed):
    port, key, api_key, origin, audit, env, sources, queue = delivery_environment(root)
    retry = LoginRetryPolicy(base_delay=0.1, max_delay=1, success_interval=0)
    with httpx.Client(
        base_url=origin, headers={"X-API-Key": api_key}, timeout=3, trust_env=False
    ) as client:
        first = WordPressLoginCollector(
            client, queue, tenant=TENANT, subject=SUBJECT, signing_key=key, retry_policy=retry
        )
        first.collect(*sources)
        original = first.spool.peek()
        if original is None or first.flush_pending() != 0 or first.spool.next_attempt() is None:
            raise RuntimeError("delivery did not survive an unavailable API")
        del first
    with (
        analysis_api(root, port, env),
        httpx.Client(
            base_url=origin,
            headers={"X-API-Key": api_key},
            timeout=10,
            trust_env=False,
        ) as client,
    ):
        wait_healthy(client)
        restarted = WordPressLoginCollector(
            client, queue, tenant=TENANT, subject=SUBJECT, signing_key=key, retry_policy=retry
        )
        outcomes = {}
        deadline = monotonic() + 12
        while len(outcomes) < len(observed) and monotonic() < deadline:
            restarted.collect(*sources)
            restarted.flush_pending()
            for name, request_id in observed.items():
                if name in outcomes:
                    continue
                response = client.get(f"/results/wp-login-{request_id}")
                if response.status_code == 404:
                    continue
                response.raise_for_status()
                result = response.json()
                review = result["wordpress_login_review"]
                if review["evidence_state"] == "verified" and review["request_id"] != request_id:
                    raise RuntimeError("API changed the correlated request ID")
                outcomes[name] = {
                    "classification": review["disposition"],
                    "evidence_state": review["evidence_state"],
                    "human_review": result["assessment"]["requires_human_review"],
                }
            if len(outcomes) < len(observed):
                sleep(0.15)
        expected = {
            "normal_login": ("accepted", "verified"),
            "normal_typo": ("invalid", "verified"),
            "normal_login_post_auth_fault": ("service_fault_after_authentication", "verified"),
            "restricted_login": ("policy_denied", "verified"),
            "restricted_login_post_auth_fault": ("policy_denied", "verified"),
            "service_fault_before_auth": ("review", "missing"),
        }
        if {k: (v["classification"], v["evidence_state"]) for k, v in outcomes.items()} != expected:
            raise RuntimeError(f"unexpected live analysis delivery: {outcomes}")
        if not all(
            outcomes[name]["human_review"]
            for name in (
                "restricted_login",
                "restricted_login_post_auth_fault",
                "service_fault_before_auth",
            )
        ):
            raise RuntimeError("required WordPress review was not retained")
        repeated = client.post("/analysis/login-delivery", json=original.model_dump(mode="json"))
        repeated.raise_for_status()
        duplicate = repeated.json()["duplicate"]
        if (
            not duplicate
            or restarted.collect(*sources) != 0
            or restarted.spool.next_attempt() is not None
        ):
            raise RuntimeError("WordPress delivery did not deduplicate a restarted collection")
        records = SQLiteAuditStore(audit).integrity()["verified_lines"]
        if records != len(expected):
            raise RuntimeError("analysis audit contains lost or duplicate events")
        return {
            "cases": outcomes,
            "audit_entries": records,
            "api_offline_before_delivery": True,
            "sender_reopened_existing_queue": True,
            "duplicate_acknowledged": duplicate,
            "provider_calls": 0,
            "historical_requests_replayed": 0,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "helper", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--xampp", type=Path, default=Path("C:/xampp"))
    args = parser.parse_args()
    result = run_fixture(args.package, args.helper, args.xampp, delivery_check=run_delivery)
    write(args.output, result)


if __name__ == "__main__":
    main()
