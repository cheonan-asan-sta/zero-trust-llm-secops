"""Compare existing authentication alerts with collector triage on a frozen public fixture."""

import argparse
import csv
import hashlib
import io
import re
from collections import defaultdict, deque
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from app.analyzers.rule_based import RuleBasedAnalyzer
from app.models import SecurityEvent, ViolationType
from scripts.evaluate_auth_alert_triage import open_http_client
from scripts.evaluate_llm_grounded import metrics
from scripts.evaluate_local_remote_holdout import fingerprint, write
from scripts.f1_lab.raw_observations import SYSLOG, raw_time
from scripts.local_keycloak_evidence_collector import submit_auth_alert_triage
from scripts.local_session_analysis_lab import LocalSessionAnalysisLab

LOG_SHA = "697097b92b58c318f53efcf93a2d14f05272734e92b30e9f02f528c3e4c9dba5"
LABEL_SHA = "cb36c17286b31918c32365588ffb0a032a23d2033a98c15a18b89d945a67c878"
SSH = re.compile(r"(\S+) sshd(?:\(pam_unix\))?\[\d+\]: (.*)")
PASSWORD = re.compile(
    r"(Accepted|Failed) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port "
)
PAM = re.compile(r"authentication failure; .*\brhost=(\S+)\s+user=(\S+)")
AUTH_TYPES = {"auth_success", "auth_failure"}
START = int(datetime(2024, 1, 1, tzinfo=UTC).timestamp())
END = int(datetime(2025, 1, 1, tzinfo=UTC).timestamp())
WINDOW_SECONDS = 600


def pinned_text(path, expected):
    with path.open("rb") as stream:
        data = stream.read(64 * 1024 + 1)
    if len(data) > 64 * 1024 or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("public authentication fixture does not match the pinned source")
    return data.decode("utf-8")


def project(source):
    first, *lines = pinned_text(source, LOG_SHA).splitlines()
    if not first.startswith("# SYNTHETIC LOG"):
        raise ValueError("public fixture marker missing")
    failures = defaultdict(deque)
    last = START
    for index, line in enumerate(lines):
        prefix = SYSLOG.match(line)
        entry = SSH.fullmatch(line[prefix.end():]) if prefix else None
        if entry is None:
            continue
        host, message = entry.groups()
        if match := PASSWORD.match(message):
            result, user, ip = match.groups()
            success = result == "Accepted"
        elif match := PAM.match(message):
            ip, user = match.groups()
            success = False
        else:
            continue
        timestamp = raw_time(line, START, END, source_timezone="UTC")
        if timestamp is None or timestamp < last:
            raise ValueError("authentication observations are out of order")
        last = timestamp
        recent = failures[host, user, ip]
        while recent and recent[0] <= timestamp - WINDOW_SECONDS:
            recent.popleft()
        if not success:
            recent.append(timestamp)
        event = SecurityEvent.model_validate({
            "event_id": f"public-auth-{index}",
            "timestamp": datetime.fromtimestamp(timestamp, UTC),
            "user": {"user_id": user, "role": "employee", "active": True},
            "device": {"device_id": host, "managed": False, "security_posture": "unknown"},
            "network": {"ip": ip, "location": "unknown"},
            "resource": {"resource_id": host, "resource_type": "server", "sensitivity": "internal"},
            "action": "LOGIN",
            "auth_context": {
                "authentication_result": "success" if success else "failure",
                "failed_attempts": min(100, len(recent)),
            },
            "behavior": {},
        })
        yield index, "auth_success" if success else "auth_failure", event


def evaluate(source, labels, output):
    output.mkdir()
    predictions = {}
    analyzer = RuleBasedAnalyzer()
    with TemporaryDirectory(prefix="public-auth-triage-") as scratch, ExitStack() as stack:
        client = open_http_client(LocalSessionAnalysisLab(Path(scratch) / "review"), stack)
        client.event_hooks["response"].append(lambda response: response.raise_for_status())
        for index, event_type, event in project(source):
            alert = analyzer.assess(event).violation_type == ViolationType.CREDENTIAL_ANOMALY
            disposition = submit_auth_alert_triage(client, event, headers={})
            predictions[index] = {"event_type": event_type, "before": alert, "disposition": disposition,
                                  "after": alert or disposition == "confirmed"}
    path = output / "predictions.json"
    write(path, predictions)
    truth = {}
    for row in csv.DictReader(io.StringIO(pinned_text(labels, LABEL_SHA))):
        if row["event_type"] in AUTH_TYPES:
            index = int(row["event_index"])
            if index in truth or row["label"] not in {"0", "1"}:
                raise ValueError("public fixture label is invalid or duplicated")
            truth[index] = (row["event_type"], row["label"] == "1")
    predicted_types = {key: row["event_type"] for key, row in predictions.items()}
    if predicted_types != {key: value[0] for key, value in truth.items()}:
        raise ValueError("public authentication predictions and publisher labels do not align")
    report = {
        mode: metrics([{"id": index, "truth": truth[index][1], "prediction": row[mode]}
                       for index, row in predictions.items()]) for mode in ("before", "after")
    }
    report.update(
        predictions_sha256=fingerprint(path), rows=len(predictions),
        pending=sum(row["disposition"] == "needs_evidence" for row in predictions.values()),
        new_false_positives=sum(
            not truth[i][1] and row["after"] and not row["before"] for i, row in predictions.items()
        ),
        lost_true_positives=sum(
            truth[i][1] and row["before"] and not row["after"] for i, row in predictions.items()
        ),
    )
    write(output / "report.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("labels", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(evaluate(args.source, args.labels, args.output))
