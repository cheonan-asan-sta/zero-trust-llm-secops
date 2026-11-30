"""Freeze and replay previously unused operator-approval workflows through the local API."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.evaluate_auth_fanout_holdout import (
    LabClock,
    batch,
    new_lab,
    open_operator_client,
    operator_scope,
    record,
)
from scripts.evaluate_local_remote_holdout import fingerprint, git, read, write


def freeze(source):
    short = batch("scope", 12, -155)
    resumed = batch("scope", 8, -760) + batch("scope", 4, -52)
    families = (
        ("approved_boundary_eight", batch("scope", 8, -235), "complete", False),
        ("approved_longer_session", batch("scope", 13, -342), "complete", False),
        (
            "approved_resumption_mixed_success",
            batch("scope", 8, -840) + batch("allow", 5, -315) + batch("scope", 3, -97),
            "complete",
            False,
        ),
        ("approved_near_ten_minutes", batch("scope", 9, -596), "complete", False),
        (
            "approved_resumption_with_other_user",
            batch("scope", 7, -695) + batch("another_user", 4, -411) + batch("scope", 4, -37),
            "complete",
            False,
        ),
        (
            "approved_local_recheck",
            batch("scope", 11, -80) + batch("identity", 4, -55),
            "complete",
            False,
        ),
        (
            "routine_under_threshold",
            batch("scope", 6, -257) + batch("allow", 8, -42),
            "none",
            False,
        ),
        (
            "routine_split_below_threshold",
            batch("scope", 6, -870) + batch("scope", 3, -40),
            "none",
            False,
        ),
        (
            "routine_failed_identity_cluster",
            batch("scope", 7, -539) + batch("identity", 12, -196),
            "none",
            False,
        ),
        (
            "routine_separate_account",
            batch("another_user", 13, -232) + batch("scope", 4, -41),
            "none",
            False,
        ),
        ("unapproved_dense_recent", short, "none", True),
        ("unapproved_resumed", resumed, "none", True),
        ("resumed_drill_expired", resumed, "expired", True),
        ("drill_not_started_at_request", short, "future", True),
        ("another_device_approval", short, "device", True),
        ("another_collector_approval", short, "source", True),
        ("union_of_partial_approvals", short, "split", True),
        ("approval_starts_mid_trace", short, "late_scope", True),
        ("revoked_approval_for_resumed_trace", resumed, "revoked", True),
        ("scope_missing_last_target", resumed, "subset", True),
    )
    cases, truth = {}, {}
    for method, rate in (("vpn", "normal"), ("remote", "high")):
        for family, history, approval, threat in families:
            key = f"fan-operator-{len(cases) + 1:03d}"
            cases[key] = {
                "family": family,
                "history": history,
                "operator_approval": approval,
                "method": method,
                "rate": rate,
            }
            truth[key] = threat
    source.mkdir()
    write(source / "truth.json", truth)
    write(
        source / "plan.json", {"cases": cases, "truth_sha256": fingerprint(source / "truth.json")}
    )
    print(fingerprint(source / "plan.json"))


def register_approval(client, headers, lab, case, anchor):
    mode = case["operator_approval"]
    if mode == "none":
        return
    targets = [
        f"observed-target-{i}" for i, (kind, _) in enumerate(case["history"]) if kind == "scope"
    ]
    scope = operator_scope(lab, anchor, targets)
    scope["valid_from"] = (anchor - timedelta(minutes=15)).isoformat()
    if mode == "expired":
        scope["valid_until"] = anchor.isoformat()
    elif mode == "future":
        scope["valid_from"] = (anchor + timedelta(minutes=1)).isoformat()
    elif mode == "device":
        scope["device_id"] = "separate-registered-device"
    elif mode == "source":
        scope["source_id"] = "separate-collector"
    elif mode == "late_scope":
        scope["valid_from"] = (anchor - timedelta(minutes=1)).isoformat()
    elif mode == "subset":
        scope["read_resource_ids"] = targets[:-1]
    scopes = (
        [{**scope, "read_resource_ids": targets[:8]}, {**scope, "read_resource_ids": targets[-8:]}]
        if mode == "split"
        else [scope]
    )
    for index, values in enumerate(scopes):
        response = client.put(
            f"/zero-trust/auth-alerts/fanout-approvals/holdout-{index}",
            headers=headers,
            json=values,
        )
        response.raise_for_status()
        if response.json()["approved_by"] != "drill-responder":
            raise ValueError("approval issuer did not match the authenticated responder")


def capture(source, output, plan_sha256, mode):
    if fingerprint(source / "plan.json") != plan_sha256:
        raise ValueError("plan seal mismatch")
    cases = read(source / "plan.json")["cases"]
    predictions, decisions = {}, {}
    with TemporaryDirectory(prefix="fanout-approval-holdout-") as temp:
        for key, case in cases.items():
            anchor = datetime.now(UTC) - timedelta(seconds=1)
            clock = LabClock(anchor - timedelta(minutes=16))
            lab = new_lab(Path(temp), key, case["history"])
            with ExitStack() as stack:
                client, collector, responder, _ = open_operator_client(
                    lab, stack, lambda clock=clock: clock.now(UTC)
                )
                if mode == "operator":
                    register_approval(client, responder, lab, case, anchor)
                for index, (kind, offset) in enumerate(case["history"]):
                    record(lab, key, case, index, kind, anchor + timedelta(seconds=offset))
                signal, decision = record(lab, key, case, "current", "current", anchor)
                if mode == "operator" and case["operator_approval"] == "revoked":
                    clock.instant = datetime.now(UTC)
                    revoked = client.post(
                        "/zero-trust/auth-alerts/fanout-approvals/holdout-0/revoke",
                        headers=responder,
                        json={"reason": "Exercise cancelled"},
                    )
                    revoked.raise_for_status()
                journal = lab.service.path.read_bytes()
                response = client.post(
                    "/zero-trust/auth-alerts/triage",
                    headers=collector,
                    json={
                        "event": signal.event.model_dump(mode="json"),
                        "evidence": signal.model_dump(mode="json"),
                    },
                )
                response.raise_for_status()
                if lab.service.path.read_bytes() != journal:
                    raise ValueError("alert review changed the policy journal")
                predictions[key] = response.json()["disposition"]
                decisions[key] = decision.decision
    output.mkdir()
    packet = output / "predictions.json"
    write(
        packet,
        {
            "plan_sha256": plan_sha256,
            "rows": predictions,
            "current_decisions": decisions,
            "head": git("rev-parse", "HEAD").decode().strip(),
            "approval_mode": mode,
        },
    )
    print(fingerprint(packet))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="phase", required=True)
    sub.add_parser("freeze").add_argument("source", type=Path)
    run = sub.add_parser("capture")
    run.add_argument("source", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("plan_sha256")
    run.add_argument("mode", choices=("without-records", "operator"))
    kwargs = vars(cli.parse_args())
    {"freeze": freeze, "capture": capture}[kwargs.pop("phase")](**kwargs)
