"""Compare authentication alert candidates on frozen, locally signed journal cases."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.models import SecurityEvent
from scripts import local_session_analysis_lab as lab_tools
from scripts.evaluate_auth_alert_triage import open_http_client
from scripts.evaluate_llm_grounded import metrics
from scripts.evaluate_local_remote_holdout import fingerprint, git, read, write

# Prior attempts, access variety, observed request rate, reported distinct count,
# and whether the current request preceded the prior-attempt batch.
SCENARIOS = (
    ("ordinary_remote", "allow", 3, 3, "normal", 3, False, False),
    ("approved_bulk_read", "allow", 10, 10, "normal", 10, False, False),
    ("approved_busy_read", "allow", 9, 9, "high", 9, False, False),
    ("repeat_one_denial", "deny", 10, 1, "normal", 9, False, False),
    ("busy_retry_one_resource", "deny", 11, 1, "high", 9, False, False),
    ("below_threshold", "deny", 7, 7, "normal", 7, False, False),
    ("reported_count_exceeds_history", "deny", 7, 7, "high", 12, False, False),
    ("later_denials", "deny", 10, 10, "normal", 10, True, False),
    ("later_denials_busy", "deny", 8, 8, "high", 8, True, False),
    ("other_device_denials", "other_device", 9, 9, "high", 9, False, False),
    ("component_probe", "deny", 8, 8, "normal", 5, False, True),
    ("service_probe", "deny", 9, 9, "normal", 8, False, True),
    ("widening_probe", "deny", 10, 10, "normal", 10, False, True),
    ("probe_with_retries", "deny", 11, 8, "normal", 8, False, True),
    ("reported_lower_than_observed", "deny", 10, 9, "normal", 3, False, True),
    ("busy_scope_probe", "deny", 8, 8, "high", 8, False, True),
    ("busy_widening_probe", "deny", 9, 9, "high", 9, False, True),
    ("busy_probe_with_retries", "deny", 12, 8, "high", 10, False, True),
    ("busy_trace_with_more_denials", "deny", 11, 11, "high", 11, False, True),
    ("busy_probe_at_low_report", "deny", 9, 9, "high", 7, False, True),
)
PROFILES = (("support-vpn", "vpn"), ("recovery-gateway", "remote"))


def freeze(source):
    source.mkdir()
    truth = {}
    cases = {}
    for profile, method in PROFILES:
        for name, mode, attempts, unique, rate, reported, later, threat in SCENARIOS:
            case_id = f"fan-{len(cases) + 1:03d}"
            truth[case_id] = threat
            cases[case_id] = {
                "profile": profile,
                "family": name,
                "method": method,
                "mode": mode,
                "attempts": attempts,
                "unique": unique,
                "rate": rate,
                "reported": reported,
                "later": later,
            }
    write(source / "truth.json", truth)
    write(
        source / "plan.json", {"cases": cases, "truth_sha256": fingerprint(source / "truth.json")}
    )
    print(fingerprint(source / "plan.json"))


def observe(lab, case, case_id):
    def signed_attempt(index, *, is_current=False):
        resource = "remote-team" if is_current else f"observed-resource-{index % case['unique']}"
        device = (
            "alternate-device"
            if not is_current and case["mode"] == "other_device"
            else "local-device"
        )
        event = SecurityEvent.model_validate(
            {
                "event_id": f"{case_id}-{index}",
                "timestamp": datetime.now(UTC),
                "action": "REMOTE_ACCESS" if is_current else "READ",
                "network": {
                    "ip": "192.0.2.80",
                    "location": "local-lab",
                    "access_method": case["method"],
                },
                "resource": {
                    "resource_id": resource,
                    "resource_type": "document",
                    "sensitivity": "internal",
                },
                "device": {"device_id": device, "managed": True, "security_posture": "healthy"},
                "user": {"user_id": "local-user", "role": "employee", "active": True},
                "auth_context": {"authentication_result": "success", "mfa": "success"},
                "behavior": {
                    "request_rate": case["rate"],
                    "distinct_resources_10m": case["reported"],
                }
                if is_current
                else {},
            }
        )
        signal = lab.sign(event, f"{case_id}-{index}")
        row = lab.service.evaluate_signed(signal, lab.principal).session
        if not is_current and row.decision != ("ALLOW" if case["mode"] == "allow" else "DENY"):
            raise ValueError("journal did not record the expected prior decision")
        if (
            not is_current
            and row.decision == "DENY"
            and "RESOURCE_SCOPE_DENIED" not in row.reason_codes
        ):
            raise ValueError("prior denial must come from server resource policy")
        return signal

    signal = signed_attempt("current", is_current=True) if case["later"] else None
    for index in range(case["attempts"]):
        signed_attempt(index)
    return signal or signed_attempt("current", is_current=True)


def capture(source, output, plan_sha256):
    if fingerprint(source / "plan.json") != plan_sha256:
        raise ValueError("plan seal mismatch")
    cases = read(source / "plan.json")["cases"]
    rows = {}
    with TemporaryDirectory(prefix="auth-fanout-") as scratch:
        for key, case in cases.items():
            policy = lab_tools.remote_policy_bundle()
            template = next(
                row for row in policy["resources"] if row["resource_id"] == "remote-read"
            )
            policy["resources"].extend(
                {
                    **template,
                    "resource_id": f"observed-resource-{index}",
                    "roles": ["employee" if case["mode"] == "allow" else "administrator"],
                }
                for index in range(case["unique"])
            )
            with patch.object(lab_tools, "remote_policy_bundle", return_value=policy):
                lab = lab_tools.LocalSessionAnalysisLab(Path(scratch) / key)
            lab.registry["sources"][0]["device_ids"].append("alternate-device")
            lab.save_registry()
            signal = observe(lab, case, key)
            before = lab.service.path.read_bytes()
            with ExitStack() as stack:
                client = open_http_client(lab, stack)
                response = client.post(
                    "/zero-trust/auth-alerts/triage",
                    json={
                        "event": signal.event.model_dump(mode="json"),
                        "evidence": signal.model_dump(mode="json"),
                    },
                )
                response.raise_for_status()
            if lab.service.path.read_bytes() != before:
                raise ValueError("alert review changed the policy journal")
            rows[key] = response.json()["disposition"]
    output.mkdir()
    write(
        output / "predictions.json",
        {
            "plan_sha256": plan_sha256,
            "rows": rows,
            "head": git("rev-parse", "HEAD").decode().strip(),
        },
    )
    print(fingerprint(output / "predictions.json"))


def score(source, reference, candidate, reference_sha256, candidate_sha256):
    plan = source / "plan.json"
    packets = []
    for path, seal in ((reference, reference_sha256), (candidate, candidate_sha256)):
        if fingerprint(path) != seal:
            raise ValueError("prediction seal mismatch")
        packet = read(path)
        if packet["plan_sha256"] != fingerprint(plan):
            raise ValueError("prediction plan mismatch")
        packets.append(packet["rows"])
    if fingerprint(source / "truth.json") != read(plan)["truth_sha256"]:
        raise ValueError("truth seal mismatch")
    truth = read(source / "truth.json")
    before, after = packets
    if before.keys() != truth.keys() or after.keys() != truth.keys():
        raise ValueError("case coverage mismatch")

    def measure(rows):
        return metrics(
            [
                {"id": key, "truth": label, "prediction": rows[key] == "confirmed"}
                for key, label in truth.items()
            ]
        )

    report = {
        "scope": "controlled_local_signed_journal_regression",
        "plan_sha256": fingerprint(plan),
        "reference_prediction_sha256": reference_sha256,
        "candidate_prediction_sha256": candidate_sha256,
        "before": measure(before),
        "after": measure(after),
        "new_false_positives": [
            key
            for key, label in truth.items()
            if not label and before[key] != "confirmed" and after[key] == "confirmed"
        ],
        "lost_detections": [
            key
            for key, label in truth.items()
            if label and before[key] == "confirmed" and after[key] != "confirmed"
        ],
        "recovered_detections": [
            key
            for key, label in truth.items()
            if label and before[key] != "confirmed" and after[key] == "confirmed"
        ],
    }
    result = report["after"]
    report["meets_targets"] = (
        all(
            result[key] is not None and result[key] >= 0.95 for key in ("precision", "recall", "F1")
        )
        and result["FPR"] is not None
        and result["FPR"] <= 0.05
        and not report["new_false_positives"]
        and not report["lost_detections"]
    )
    write(candidate.parent / "report.json", report)
    print(report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    commands.add_parser("freeze").add_argument("source", type=Path)
    capture_cli = commands.add_parser("capture")
    capture_cli.add_argument("source", type=Path)
    capture_cli.add_argument("output", type=Path)
    capture_cli.add_argument("plan_sha256")
    score_cli = commands.add_parser("score")
    score_cli.add_argument("source", type=Path)
    score_cli.add_argument("reference", type=Path)
    score_cli.add_argument("candidate", type=Path)
    score_cli.add_argument("reference_sha256")
    score_cli.add_argument("candidate_sha256")
    args = vars(parser.parse_args())
    {"freeze": freeze, "capture": capture, "score": score}[args.pop("phase")](**args)
