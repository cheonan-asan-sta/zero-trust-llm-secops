"""Serve an isolated, loopback-only dashboard with optional synthetic API records.

Run as a module. This process ignores dotenv and inherited application settings.
No cloud backend, API key, model call, trusted source or external response is used.
"""

import argparse
import json
import os
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

SCHEMA = "dashboard-demo-1"
DEMO_SCENARIOS = (
    "NORMAL-01", "NORMAL-02", "NORMAL-03", "ZT-S01", "ZT-S02", "ZT-S03", "ZT-S04", "ZT-S05",
)
DEMO_RESOURCE = "zt-demo-documents"
MARKER = "dashboard-demo.json"
LEASE = ".dashboard-demo.lock"


class DemoBusy(RuntimeError):
    pass


@contextmanager
def reserve_demo(directory):
    """Keep one launcher in charge of seeding and serving this directory."""
    with (directory / LEASE).open("a+b") as lease:
        try:
            if os.name == "nt":
                import msvcrt

                lease.seek(0)
                msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise DemoBusy("demo directory is already in use") from exc
        try:
            yield
        finally:
            if os.name == "nt":
                lease.seek(0)
                msvcrt.locking(lease.fileno(), msvcrt.LK_UNLCK, 1)


def save_marker(marker, metadata):
    with TemporaryDirectory(prefix=".demo-marker-", dir=marker.parent) as temporary:
        pending = Path(temporary) / MARKER
        with pending.open("w", encoding="utf-8") as stream:
            stream.write(json.dumps(metadata, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, marker)


def isolated_app(directory: Path):
    from app import config

    # This launcher owns its child process; do not mutate an already running app.
    for name in list(os.environ):
        if name.lower() in config.Settings.model_fields:
            os.environ.pop(name)
    config.Settings.model_config["env_file"] = None
    settings = config.Settings(
        _env_file=None,
        app_environment="local",
        analyzer_mode="rule",
        auth_mode="disabled",
        audit_backend="jsonl",
        audit_log_path=directory / "audit.jsonl",
        case_log_path=directory / "cases.jsonl",
        outbox_log_path=directory / "integration-outbox.jsonl",
        zero_trust_db_path=directory / "zero-trust.sqlite3",
        behavior_context_db_path=directory / "behavior-context.sqlite3",
        trusted_signal_sources_path=None,
        openai_api_key=None,
        openai_api_key_secret_arn=None,
        allowed_hosts="127.0.0.1,localhost,testserver",
    )
    config.get_settings = lambda: settings
    from app.main import app

    @app.middleware("http")
    async def synthetic_scope(request, call_next):
        response = await call_next(request)
        response.headers["X-Secops-Data-Scope"] = "synthetic-dashboard-demo"
        return response

    return app


def demo_event(client, posture="healthy", mfa="success"):
    response = client.post("/events/simulate", json={"scenario_id": "NORMAL-01", "count": 1})
    if response.status_code != 200:
        raise RuntimeError(f"Could not generate a demo event: HTTP {response.status_code}")
    event = response.json()[0]
    event.pop("ground_truth", None)
    event["event_id"] = "demo-signal-" + uuid4().hex
    event["timestamp"] = datetime.now(UTC).isoformat()
    event["user"]["role"] = "employee"
    event["device"]["security_posture"] = posture
    event["resource"] = {
        "resource_id": DEMO_RESOURCE, "resource_type": "document", "sensitivity": "internal",
    }
    event["auth_context"].update(authentication_result="success", mfa=mfa)
    return event


def seed(app):
    from fastapi.testclient import TestClient

    def post(client, path, body, expected=200):
        response = client.post(path, json=body)
        if response.status_code != expected:
            raise RuntimeError(f"Synthetic seed failed: {path}, HTTP {response.status_code}")
        return response.json()

    with TestClient(app) as client:
        for scenario_id in DEMO_SCENARIOS:
            events = post(client, "/events/simulate", {"scenario_id": scenario_id, "count": 3})
            for event in events:
                event.pop("ground_truth", None)
                event["event_id"] = "demo-log-" + uuid4().hex
                post(client, "/analysis", event)
        for index, posture in enumerate(("healthy", "healthy", "healthy", "compromised")):
            event = demo_event(client, posture, mfa="unknown" if index == 2 else "success")
            session_id = "demo-session-" + uuid4().hex
            decision = post(client, "/zero-trust/sessions/evaluate", {
                "session_id": session_id, "expected_version": 0, "event": event,
            })
            if index == 3:
                post(client, "/response/requests", {
                    "request_id": "demo-response-" + uuid4().hex,
                    "session_id": session_id,
                    "expected_session_version": decision["session"]["version"],
                    "action": "isolate_device",
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                    "reason": "합성 시연: 침해 신호 이후 기기 격리 제안. 실제 승인과 외부 격리는 수행하지 않음.",
                }, expected=201)


def verify_demo():
    """Check the dashboard's demonstration routes in a disposable local store."""
    from copy import deepcopy

    from fastapi.testclient import TestClient

    with (
        TemporaryDirectory(prefix="secops-dashboard-verify-") as tmp,
        TestClient(isolated_app(Path(tmp))) as client,
    ):
        checks = {}

        def check(name, condition):
            if not condition:
                raise RuntimeError(f"Dashboard verification failed: {name}")
            checks[name] = True

        def evaluate(session_id, event, version=0):
            result = client.post("/zero-trust/sessions/evaluate", json={
                "session_id": session_id, "expected_version": version, "event": event,
            })
            if result.status_code != 200:
                raise RuntimeError(f"Session evaluation failed: HTTP {result.status_code}")
            return result.json()

        def access(session_id, grant):
            return client.post("/zero-trust/protected-access", json={
                "session_id": session_id, "resource_id": DEMO_RESOURCE,
                "action": "READ", "grant_token": grant,
            })

        dashboard = client.get("/")
        check("dashboard", dashboard.status_code == 200 and 'id="demoHistory"' in dashboard.text)
        event = demo_event(client)
        normal_id = "demo-" + uuid4().hex
        normal = evaluate(normal_id, event)
        check("healthy_session", normal["session"]["status"] == "ACTIVE" and normal["grant_token"])
        allowed = access(normal_id, normal["grant_token"])
        check("document_delivered", allowed.status_code == 200 and bool(allowed.json()["content"]))
        repeated = access(normal_id, normal["grant_token"])
        check("grant_single_use", repeated.status_code == 403 and repeated.json()["content"] is None)

        affected_id = "demo-" + uuid4().hex
        event["event_id"] = "demo-signal-" + uuid4().hex
        affected = evaluate(affected_id, event)
        check("grant_before_revocation", affected["grant_token"] is not None)
        changed = deepcopy(event)
        changed["event_id"] = "demo-signal-" + uuid4().hex
        changed["timestamp"] = datetime.now(UTC).isoformat()
        changed["device"]["security_posture"] = "compromised"
        revoked = evaluate(affected_id, changed, affected["session"]["version"])
        check("session_revoked", revoked["session"]["status"] == "REVOKED" and not revoked["grant_token"])
        denied = access(affected_id, affected["grant_token"])
        check(
            "revoked_grant_denied",
            denied.status_code == 403 and denied.json()["content"] is None
            and denied.json()["reason_code"] == "SESSION_NOT_AUTHORIZED",
        )
        history = client.get(f"/zero-trust/sessions/{affected_id}")
        check(
            "session_history",
            history.status_code == 200
            and {item["status"] for item in history.json()} == {"ACTIVE", "REVOKED"},
        )
        unaffected = client.get(f"/zero-trust/sessions/{normal_id}")
        check(
            "other_session_unaffected",
            unaffected.status_code == 200 and {item["status"] for item in unaffected.json()} == {"ACTIVE"},
        )
    return {"schema": "dashboard-demo-verification-1", "scope": "synthetic-local", "checks": checks}


def serve_demo(args, parser, directory, marker):
    if not marker.is_file() and any(entry.name != LEASE for entry in directory.iterdir()):
        parser.error("data directory is not owned by this demo; choose a new empty directory")
    try:
        metadata = json.loads(marker.read_text(encoding="utf-8")) if marker.is_file() else {
            "schema": SCHEMA, "synthetic": True, "seed_state": "empty",
        }
    except (ValueError, OSError):
        parser.error("unexpected demo marker; choose a new empty directory")
    if (not isinstance(metadata, dict) or metadata.get("schema") != SCHEMA
            or metadata.get("synthetic") is not True
            or metadata.get("seed_state") not in ("empty", "started", "complete")):
        parser.error("unexpected demo marker; choose a new empty directory")
    if metadata["seed_state"] == "started":
        parser.error("previous seeding was interrupted; preserve it and choose a new data directory")
    save_marker(marker, metadata)
    app = isolated_app(directory)
    if args.seed and metadata["seed_state"] != "complete":
        metadata["seed_state"] = "started"
        save_marker(marker, metadata)
        seed(app)
        metadata["seed_state"] = "complete"
        save_marker(marker, metadata)
    print(f"Synthetic local dashboard: http://127.0.0.1:{args.port}", flush=True)
    print(f"Isolated records: {directory}", flush=True)
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    if args.stop_on_stdin_eof:
        import sys
        from threading import Thread

        def stop_at_eof():
            sys.stdin.read()
            server.should_exit = True

        Thread(target=stop_at_eof, daemon=True).start()
    server.run()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("runtime/dashboard-demo"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--stop-on-stdin-eof", action="store_true", help=argparse.SUPPRESS)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--seed", action="store_true", help="Seed synthetic records once via actual APIs")
    mode.add_argument("--verify", action="store_true", help="Verify the demo offline and exit")
    args = parser.parse_args()
    if args.verify:
        print(json.dumps(verify_demo(), sort_keys=True))
        return
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    directory = args.data_dir.resolve()
    marker = directory / MARKER
    if (directory.exists() and not marker.is_file()
            and any(entry.name != LEASE for entry in directory.iterdir())):
        parser.error("data directory is not owned by this demo; choose a new empty directory")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with reserve_demo(directory):
            serve_demo(args, parser, directory, marker)
    except DemoBusy as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
