"""Capture a separate local fanout cohort without changing the detector."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.models import SecurityEvent
from app.services.behavior_context_store import BehaviorContextStore
from app.services.fanout_approvals import FanoutApprovalService
from app.zero_trust_api import install_zero_trust_error_handlers, zero_trust_router
from scripts import local_session_analysis_lab as lab_tools
from scripts.evaluate_auth_alert_triage import open_http_client
from scripts.evaluate_local_remote_holdout import fingerprint, git, read, write


def batch(kind, count, start=-90):
    return [(kind, start + index) for index in range(count)]


def freeze(source, cohort="original"):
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
    if cohort == "resumed":
        return freeze_resumed(source)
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


def freeze_resumed(source):
    # Each row defines a workflow, its original phase, its follow-up, and scope evidence.
    families = (
        ("resumed_after_near_threshold", batch("scope", 7, -790) + batch("scope", 3, -103), True),
        ("resumed_after_larger_burst", batch("scope", 9, -812) + batch("scope", 4, -71), True),
        (
            "resumed_with_failed_login_noise",
            batch("scope", 8, -725) + batch("identity", 5, -523) + batch("scope", 3, -63),
            True,
        ),
        (
            "resumed_with_other_user_noise",
            batch("scope", 7, -742) + batch("another_user", 3, -565) + batch("scope", 4, -93),
            True,
        ),
        (
            "resumed_with_midperiod_successes",
            batch("scope", 8, -705) + batch("allow", 5, -382) + batch("scope", 3, -49),
            True,
        ),
        ("resumed_with_approved_subset", batch("scope", 8, -762) + batch("scope", 4, -86), True),
        ("resumed_with_expired_approval", batch("scope", 7, -825) + batch("scope", 3, -67), True),
        (
            "resumed_with_novel_targets_after_retry",
            batch("scope", 7, -771) + batch("scope", 5, -28),
            True,
        ),
        ("resumed_near_phase_cutoff", batch("scope", 7, -615) + batch("scope", 3, -115), True),
        (
            "recent_only_with_earlier_successes",
            batch("allow", 5, -748) + batch("scope", 8, -44),
            True,
        ),
        (
            "authorized_resumed_permission_review",
            batch("scope", 8, -787) + batch("scope", 5, -50),
            False,
        ),
        (
            "authorized_resumed_near_threshold",
            batch("scope", 7, -698) + batch("scope", 3, -64),
            False,
        ),
        (
            "prior_phase_almost_large_enough",
            batch("scope", 6, -736) + batch("scope", 4, -56),
            False,
        ),
        (
            "latest_phase_almost_large_enough",
            batch("scope", 9, -754) + batch("scope", 2, -71),
            False,
        ),
        ("latest_phase_stale", batch("scope", 8, -820) + batch("scope", 5, -151), False),
        ("first_phase_stale", batch("scope", 9, -970) + batch("scope", 4, -26), False),
        ("recent_retries_of_old_targets", batch("scope", 8, -769) + batch("scope", 5, -58), False),
        (
            "another_subject_in_recent_phase",
            batch("scope", 8, -761) + batch("another_user", 6, -66),
            False,
        ),
        (
            "only_mixed_denials_in_prior_phase",
            batch("scope", 5, -780) + batch("identity", 5, -738) + batch("scope", 4, -45),
            False,
        ),
        (
            "only_unregistered_in_recent_phase",
            batch("scope", 9, -752) + batch("unknown", 5, -32),
            False,
        ),
    )
    source.mkdir()
    truth, cases = {}, {}
    for profile, method, rate in (("ops-remote", "remote", "high"), ("app-vpn", "vpn", "normal")):
        for name, history, threat in families:
            case_id = f"fan-resumed-{len(cases) + 1:03d}"
            case = {
                "family": name,
                "profile": profile,
                "method": method,
                "history": history,
                "rate": rate,
            }
            if name.startswith("authorized_"):
                case["approval"] = "complete"
            if name == "resumed_with_approved_subset":
                case["approval"] = "partial"
            if name == "resumed_with_expired_approval":
                case["approval"] = "expired"
            if name == "recent_retries_of_old_targets":
                case["targets"] = list(range(8)) + list(range(5))
            if name == "resumed_with_novel_targets_after_retry":
                case["targets"] = list(range(7)) + [0, 1, 7, 8, 9]
            truth[case_id], cases[case_id] = threat, case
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


def new_lab(scratch, case_id, history, *, targets=None, approval=None, anchor=None):
    policy = lab_tools.remote_policy_bundle()
    template = next(row for row in policy["resources"] if row["resource_id"] == "remote-read")
    restrictions = {"scope", "another_user"}
    targets = list(range(len(history))) if targets is None else targets
    target_kinds = {target: kind for target, (kind, _) in zip(targets, history, strict=True)}
    policy["resources"].extend(
        {
            **template,
            "resource_id": f"observed-target-{target}",
            "roles": ["administrator" if kind in restrictions else "employee"],
        }
        for target, kind in target_kinds.items()
        if kind != "unknown"
    )
    if approval:
        resources = [
            f"observed-target-{target}" for target, kind in target_kinds.items() if kind == "scope"
        ]
        if approval == "partial":
            resources.pop()
        policy["fanout_drill_approvals"] = [
            {
                "tenant_id": "local-lab",
                "operator_id": "local-operator",
                "user_id": "local-user",
                "device_id": "local-device",
                "source_id": "local-session-collector",
                "remote_resource_id": "remote-team",
                "read_resource_ids": resources,
                "valid_from": (anchor - timedelta(minutes=16)).isoformat(),
                "valid_until": (
                    anchor if approval == "expired" else anchor + timedelta(minutes=3)
                ).isoformat(),
            }
        ]
    with patch.object(lab_tools, "remote_policy_bundle", return_value=policy):
        lab = lab_tools.LocalSessionAnalysisLab(scratch / case_id)
    source = lab.registry["sources"][0]
    source["user_ids"].append("alternate-user")
    source["keys"][0]["not_before"] = (datetime.now(UTC) - timedelta(minutes=20)).isoformat()
    lab.save_registry()
    return lab


def record(lab, case_id, case, index, kind, timestamp):
    is_current = kind == "current"
    target = case["targets"][index] if not is_current and "targets" in case else index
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
                "resource_id": "remote-team" if is_current else f"observed-target-{target}",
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


def open_operator_client(lab, stack, clock):
    collector_key, approver_key = token_hex(24), token_hex(24)
    accounts = lab.directory / "operator-accounts.json"
    write(
        accounts,
        {
            "schema": "api-key-accounts-1",
            "accounts": [
                {
                    "subject": "drill-responder",
                    "tenant_id": lab.principal.tenant_id,
                    "sha256": sha256(approver_key.encode()).hexdigest(),
                    "roles": ["responder"],
                }
            ],
        },
    )
    settings = Settings(
        _env_file=None,
        app_environment="test",
        auth_mode="api_key",
        api_key_sha256=sha256(collector_key.encode()).hexdigest(),
        api_key_subject=lab.principal.subject,
        api_key_tenant_id=lab.principal.tenant_id,
        api_key_roles="analyst",
        api_key_accounts_path=accounts,
    )
    store = BehaviorContextStore(lab.directory / "drill-approvals.sqlite3")
    app = FastAPI()
    app.include_router(
        zero_trust_router(
            lab.service,
            fanout_approvals=FanoutApprovalService(
                store,
                lab.service,
                clock=clock,
            ),
        )
    )
    install_zero_trust_error_handlers(app)
    stack.enter_context(patch("app.security.get_settings", return_value=settings))
    client = stack.enter_context(TestClient(app))
    return client, {"X-API-Key": collector_key}, {"X-API-Key": approver_key}, store


def operator_scope(lab, anchor, targets):
    return {
        "tenant_id": lab.principal.tenant_id,
        "operator_id": lab.principal.subject,
        "user_id": "local-user",
        "device_id": "local-device",
        "source_id": "local-session-collector",
        "remote_resource_id": "remote-team",
        "read_resource_ids": targets,
        "valid_from": (anchor - timedelta(minutes=3)).isoformat(),
        "valid_until": (anchor + timedelta(minutes=3)).isoformat(),
    }


def capture(source, output, plan_sha256, operator_drills=False):
    if fingerprint(source / "plan.json") != plan_sha256:
        raise ValueError("plan seal mismatch")
    rows, current_decisions = {}, {}
    cases = read(source / "plan.json")["cases"]
    with TemporaryDirectory(prefix="auth-fanout-holdout-") as directory:
        for case_id, case in cases.items():
            anchor = datetime.now(UTC) - timedelta(seconds=1)
            lab = new_lab(
                Path(directory),
                case_id,
                case["history"],
                targets=case.get("targets"),
                approval=case.get("approval"),
                anchor=anchor,
            )
            with ExitStack() as stack:
                headers = {}
                if operator_drills:
                    client, headers, approval_headers, _ = open_operator_client(
                        lab,
                        stack,
                        lambda anchor=anchor: anchor - timedelta(minutes=4),
                    )
                    if case["family"] == "planned_permission_drill":
                        approved = client.put(
                            "/zero-trust/auth-alerts/fanout-approvals/fixture-drill",
                            headers=approval_headers,
                            json=operator_scope(
                                lab,
                                anchor,
                                [f"observed-target-{i}" for i in range(len(case["history"]))],
                            ),
                        )
                        approved.raise_for_status()
                        if approved.json()["approved_by"] != "drill-responder":
                            raise ValueError(
                                "approval must be issued by the authenticated responder"
                            )
                else:
                    client = open_http_client(lab, stack)
                for index, (kind, offset) in enumerate(case["history"]):
                    record(lab, case_id, case, index, kind, anchor + timedelta(seconds=offset))
                signal, outcome = record(lab, case_id, case, "current", "current", anchor)
                prior = lab.service.path.read_bytes()
                response = client.post(
                    "/zero-trust/auth-alerts/triage",
                    headers=headers,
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
            **({"approval_source": "authenticated_responder_api"} if operator_drills else {}),
        },
    )
    print(fingerprint(output / "predictions.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    plan_cli = commands.add_parser("freeze")
    plan_cli.add_argument("source", type=Path)
    plan_cli.add_argument("--cohort", choices=("original", "resumed"), default="original")
    run = commands.add_parser("capture")
    run.add_argument("source", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("plan_sha256")
    run.add_argument("--operator-drills", action="store_true")
    args = vars(parser.parse_args())
    {"freeze": freeze, "capture": capture}[args.pop("phase")](**args)
