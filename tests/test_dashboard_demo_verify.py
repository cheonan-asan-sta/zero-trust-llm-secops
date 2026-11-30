import json
import os
import subprocess
import sys
from pathlib import Path

from scripts.serve_dashboard_demo import MARKER, SCHEMA, reserve_demo, save_marker


def test_dashboard_verification_uses_disposable_store(tmp_path):
    source = Path(__file__).resolve().parents[1]
    protected_store = tmp_path / "existing-demo"
    protected_store.mkdir()
    marker = protected_store / "marker.txt"
    marker.write_text("keep", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "scripts.serve_dashboard_demo", "--verify",
         "--data-dir", str(protected_store)],
        cwd=source,
        env={**os.environ, "ANALYZER_MODE": "openai", "AUDIT_LOG_PATH": str(marker)},
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    report = json.loads(result.stdout)
    assert report["scope"] == "synthetic-local"
    assert all(report["checks"].values())
    assert {"document_delivered", "grant_single_use", "revoked_grant_denied",
            "session_history", "other_session_unaffected"} <= report["checks"].keys()
    assert "grant_token" not in result.stdout
    assert list(protected_store.iterdir()) == [marker]
    assert marker.read_text(encoding="utf-8") == "keep"


def test_same_demo_directory_has_one_owner_and_keeps_interrupted_records(tmp_path):
    source = Path(__file__).resolve().parents[1]
    command = [sys.executable, "-m", "scripts.serve_dashboard_demo", "--seed",
               "--data-dir", str(tmp_path)]
    marker = tmp_path / MARKER
    save_marker(marker, {"schema": SCHEMA, "synthetic": True, "seed_state": "started"})
    audit = tmp_path / "audit.jsonl"
    audit.write_bytes(b'{"partial_demo_record":true}\n')

    with reserve_demo(tmp_path):
        busy = subprocess.run(
            command, cwd=source, capture_output=True, text=True, timeout=15, check=False,
        )
    assert busy.returncode == 2
    assert "demo directory is already in use" in busy.stderr

    interrupted = subprocess.run(
        command, cwd=source, capture_output=True, text=True, timeout=15, check=False,
    )
    assert interrupted.returncode == 2
    assert "previous seeding was interrupted" in interrupted.stderr
    assert json.loads(marker.read_bytes())["seed_state"] == "started"
    assert audit.read_bytes() == b'{"partial_demo_record":true}\n'
