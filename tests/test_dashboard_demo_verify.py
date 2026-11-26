import json
import os
import subprocess
import sys
from pathlib import Path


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
