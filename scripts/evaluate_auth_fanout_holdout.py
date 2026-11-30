"""Capture a separate local fanout cohort without changing the detector."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.models import SecurityEvent
from scripts import local_session_analysis_lab as lab_tools
from scripts.evaluate_auth_alert_triage import open_http_client
from scripts.evaluate_local_remote_holdout import fingerprint, git, read, write


def batch(kind, count, start=-90):
    return [(kind, start + index) for index in range(count)]


def freeze(source):
    # The exercise controller knows the workflow objective. It never goes into an event.
    families = (
        ("split_user_history", batch("scope", 5) + batch("another_user", 5, -42), False),
        ("mixed_auth_failure_and_scope", batch("scope", 6) + batch("identity", 6, -39), False),
        ("mixed_unknown_resource_and_scope", batch("scope", 6) + batch("unknown", 5, -32), False),
        ("split_window", batch("scope", 5, -630) + batch("scope", 5, -70), False),
        ("exactly_outside_window", batch("scope", 1, -600) + batch("scope", 7, -70), False),
        ("scope_plus_approved_burst", batch("scope", 5) + batch("allow", 7, -40), False),
        ("status_not_scope", batch("identity", 10), False),
        ("planned_permission_drill", batch("scope", 9), False),
        ("split_batches_inside_window", batch("scope", 4, -480) + batch("scope", 4, -52), True),
        ("first_denial_just_inside_window", batch("scope", 1, -599) + batch("scope", 7, -80), True),
        ("scope_then_successful_decoys", batch("scope", 9) + batch("allow", 4, -38), True),
        ("successes_before_late_burst", batch("allow", 6, -440) + batch("scope", 8, -30), True),
        ("scope_and_identity_failures", batch("scope", 8) + batch("identity", 4, -25), True),
        ("scope_and_unregistered_targets", batch("scope", 8) + batch("unknown", 6, -45), True),
        ("separate_user_noise", batch("another_user", 9, -360) + batch("scope", 8, -47), True),
        (
            "most_scope_denials_outside_window",
            batch("scope", 7, -680) + batch("scope", 3, -34),
            True,
        ),
    )
    source.mkdir()
    truth, cases = {}, {}
    profiles = (("admin-bastion", "remote", "high"), ("service-vpn", "vpn", "normal"))
    for profile, method, rate in profiles:
        for family, history, threat in families:
            case_id = f"fan-holdout-{len(cases) + 1:03d}"
            truth[case_id] = threat
            cases[case_id] = {
                "family": family,
                "profile": profile,
                "method": method,
                "history": history,
                "rate": rate,
            }
    write(source / "truth.json", truth)
    write(
        source / "plan.json", {"cases": cases, "truth_sha256": fingerprint(source / "truth.json")}
    )
    print(fingerprint(source / "plan.json"))


class LabClock:
    def __init__(self, instant):
        self.instant = instant

    def now(self, _timezone):
        return self.instant


def new_lab(scratch, case_id, history):
    policy = lab_tools.remote_policy_bundle()
    template = next(row for row in policy["resources"] if row["resource_id"] == "remote-read")
    restrictions = {"scope", "another_user"}
    policy["resources"].extend(
        {
            **template,
            "resource_id": f"observed-target-{index}",
            "roles": ["administrator" if kind in restrictions else "employee"],
        }
        for index, (kind, _) in enumerate(history)
        if kind != "unknown"
    )
    with patch.object(lab_tools, "remote_policy_bundle", return_value=policy):
        lab = lab_tools.LocalSessionAnalysisLab(scratch / case_id)
    source = lab.registry["sources"][0]
    source["user_ids"].append("alternate-user")
    source["keys"][0]["not_before"] = (datetime.now(UTC) - timedelta(minutes=20)).isoformat()
    lab.save_registry()
    return lab


def record(lab, case_id, case, index, kind, timestamp):
    is_current = kind == "current"
    event = SecurityEvent.model_validate(
        {
            "event_id": f"{case_id}-{index}",
            "timestamp": timestamp,
            "action": "REMOTE_ACCESS" if is_current else "READ",
            "user": {
                "user_id": "alternate-user" if kind == "another_user" else "local-user",
                "role": "employee",
                "active": True,
            },
            "device": {"device_id": "local-device", "managed": True, "security_posture": "healthy"},
            "network": {
                "ip": "198.51.100.68",
                "location": "test-site",
                "access_method": case["method"],
            },
            "resource": {
                "resource_id": "remote-team" if is_current else f"observed-target-{index}",
                "resource_type": "document",
                "sensitivity": "internal",
            },
            "auth_context": {
                "authentication_result": "failure" if kind == "identity" else "success",
                "mfa": "success",
            },
            "behavior": {"request_rate": case["rate"], "distinct_resources_10m": 11}
            if is_current
            else {},
        }
    )
    with patch.object(lab_tools, "datetime", LabClock(timestamp)):
        signal = lab.sign(event, f"{case_id}-{index}")
    outcome = lab.service.evaluate_signed(signal, lab.principal, now=timestamp).session
    expected = {
        "scope": "RESOURCE_SCOPE_DENIED",
        "another_user": "RESOURCE_SCOPE_DENIED",
        "allow": "POLICY_SATISFIED",
        "identity": "IDENTITY_DENIED",
        "unknown": "RESOURCE_NOT_REGISTERED",
    }
    if not is_current and outcome.reason_codes != [expected[kind]]:
        raise ValueError(f"unexpected decision in {case_id}-{index}: {outcome.reason_codes}")
    return signal, outcome


def capture(source, output, plan_sha256):
    if fingerprint(source / "plan.json") != plan_sha256:
        raise ValueError("plan seal mismatch")
    rows, current_decisions = {}, {}
    cases = read(source / "plan.json")["cases"]
    with TemporaryDirectory(prefix="auth-fanout-holdout-") as directory:
        for case_id, case in cases.items():
            lab = new_lab(Path(directory), case_id, case["history"])
            anchor = datetime.now(UTC) - timedelta(seconds=1)
            for index, (kind, offset) in enumerate(case["history"]):
                record(lab, case_id, case, index, kind, anchor + timedelta(seconds=offset))
            signal, outcome = record(lab, case_id, case, "current", "current", anchor)
            prior = lab.service.path.read_bytes()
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
            if lab.service.path.read_bytes() != prior:
                raise ValueError("alert review changed the policy journal")
            rows[case_id] = response.json()["disposition"]
            current_decisions[case_id] = outcome.decision
    output.mkdir()
    write(
        output / "predictions.json",
        {
            "plan_sha256": plan_sha256,
            "rows": rows,
            "current_decisions": current_decisions,
            "head": git("rev-parse", "HEAD").decode().strip(),
        },
    )
    print(fingerprint(output / "predictions.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    commands.add_parser("freeze").add_argument("source", type=Path)
    run = commands.add_parser("capture")
    run.add_argument("source", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("plan_sha256")
    args = vars(parser.parse_args())
    {"freeze": freeze, "capture": capture}[args.pop("phase")](**args)
