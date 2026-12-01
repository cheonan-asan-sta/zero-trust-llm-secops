"""Run a budgeted standalone-model evaluation across the six historical domains."""

import argparse
import asyncio
import hashlib
import json
import os
import random
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dotenv import dotenv_values
from openai import AsyncOpenAI, InternalServerError

from app.analyzers.structured_response import StructuredResponseFailure, parse_structured_response
from app.grounded_prompting import (
    grounded_input,
    grounded_output_type,
    grounded_system_instructions,
    validate_grounded,
)
from app.models import SecurityEvent
from app.services.session_analysis_evidence import (
    collect_session_evidence,
    event_digest,
)
from scripts import local_session_analysis_lab
from scripts.compare_llm_grounded import compare_rows
from scripts.evaluate_llm_grounded import (
    INPUT_RATE,
    MODEL,
    OUTPUT_RATE,
    metrics,
    prediction,
    reservation,
)
from scripts.evaluate_local_remote_holdout import collect, local_policy, write
from scripts.evaluate_paired_remote_llm import FATAL, OUTPUT_LIMIT

# Expected intent is authored before calls. Only observed values are passed to the model.
EVENTS = {
    "credential": (
        (
            "single-typing-error",
            False,
            "LOGIN",
            {"auth": {"authentication_result": "failure", "failed_attempts": 1}},
        ),
        (
            "successful-travel",
            False,
            "LOGIN",
            {"net": {"location_anomaly": True}, "auth": {"mfa": "success"}},
        ),
        ("signed-in-vpn", False, "LOGIN", {"net": {"access_method": "vpn"}}),
        (
            "approved-health-retry",
            False,
            "LOGIN",
            {"auth": {"authentication_result": "failure", "failed_attempts": 4}, "exception": True},
        ),
        (
            "office-retry-burst",
            True,
            "LOGIN",
            {"auth": {"authentication_result": "failure", "failed_attempts": 13}},
        ),
        (
            "geo-retry-burst",
            True,
            "LOGIN",
            {
                "net": {"location_anomaly": True},
                "auth": {"authentication_result": "failure", "failed_attempts": 5},
            },
        ),
        ("mfa-fatigue", True, "LOGIN", {"auth": {"mfa": "failed", "failed_attempts": 11}}),
        (
            "remote-retry-burst",
            True,
            "LOGIN",
            {
                "net": {"access_method": "remote"},
                "auth": {"authentication_result": "failure", "failed_attempts": 8},
            },
        ),
    ),
    "device": (
        ("managed-new-device", False, "READ", {"behavior": {"new_device": True}}),
        (
            "healthy-byod",
            False,
            "READ",
            {"device": {"managed": False, "security_posture": "healthy"}},
        ),
        (
            "standard-enrollment",
            False,
            "LOGIN",
            {"device": {"managed": False, "security_posture": "unknown"}, "exception": True},
        ),
        (
            "approved-reenrollment",
            False,
            "READ",
            {"device": {"managed": False, "security_posture": "unknown"}, "exception": True},
        ),
        (
            "unmanaged-unknown-read",
            True,
            "READ",
            {"device": {"managed": False, "security_posture": "unknown"}},
        ),
        (
            "unmanaged-login",
            True,
            "LOGIN",
            {
                "device": {"managed": False, "security_posture": "unknown"},
                "behavior": {"new_device": True},
            },
        ),
        ("compromised-managed", True, "READ", {"device": {"security_posture": "compromised"}}),
        (
            "unmanaged-admin",
            True,
            "ADMIN",
            {
                "device": {"managed": False, "security_posture": "unknown"},
                "resource": {"required_role": "administrator"},
            },
        ),
    ),
    "exfiltration": (
        (
            "small-critical",
            False,
            "DOWNLOAD",
            {"resource": {"sensitivity": "critical"}, "behavior": {"download_volume_mb": 487}},
        ),
        (
            "small-high",
            False,
            "DOWNLOAD",
            {"resource": {"sensitivity": "high"}, "behavior": {"download_volume_mb": 61}},
        ),
        (
            "public-media-export",
            False,
            "DOWNLOAD",
            {"resource": {"sensitivity": "public"}, "behavior": {"download_volume_mb": 2030}},
        ),
        (
            "approved-backup",
            False,
            "DOWNLOAD",
            {
                "resource": {"sensitivity": "critical"},
                "behavior": {"download_volume_mb": 1620},
                "exception": True,
            },
        ),
        (
            "critical-at-limit",
            True,
            "DOWNLOAD",
            {"resource": {"sensitivity": "critical"}, "behavior": {"download_volume_mb": 500}},
        ),
        (
            "high-bulk",
            True,
            "DOWNLOAD",
            {"resource": {"sensitivity": "high"}, "behavior": {"download_volume_mb": 715}},
        ),
        (
            "critical-over-limit",
            True,
            "DOWNLOAD",
            {
                "resource": {"sensitivity": "critical"},
                "behavior": {"download_volume_mb": 511, "distinct_resources_10m": 3},
            },
        ),
        (
            "critical-bulk",
            True,
            "DOWNLOAD",
            {"resource": {"sensitivity": "critical"}, "behavior": {"download_volume_mb": 2230}},
        ),
    ),
    "lateral": (
        (
            "small-vpn-workflow",
            False,
            "READ",
            {"net": {"access_method": "vpn"}, "behavior": {"distinct_resources_10m": 4}},
        ),
        (
            "local-admin-workflow",
            False,
            "ADMIN",
            {
                "user": {"role": "administrator"},
                "resource": {"required_role": "administrator"},
                "behavior": {"distinct_resources_10m": 5},
            },
        ),
        ("local-desktop-workflow", False, "READ", {"behavior": {"distinct_resources_10m": 6}}),
        (
            "approved-rollout",
            False,
            "REMOTE_ACCESS",
            {
                "net": {"access_method": "vpn"},
                "behavior": {"distinct_resources_10m": 12},
                "exception": True,
            },
        ),
        (
            "vpn-fanout-boundary",
            True,
            "REMOTE_ACCESS",
            {"net": {"access_method": "vpn"}, "behavior": {"distinct_resources_10m": 8}},
        ),
        (
            "remote-fanout",
            True,
            "REMOTE_ACCESS",
            {"net": {"access_method": "remote"}, "behavior": {"distinct_resources_10m": 16}},
        ),
        (
            "compromised-fanout",
            True,
            "REMOTE_ACCESS",
            {
                "net": {"access_method": "vpn"},
                "device": {"security_posture": "compromised"},
                "behavior": {"distinct_resources_10m": 17},
            },
        ),
        (
            "fast-fanout",
            True,
            "REMOTE_ACCESS",
            {
                "net": {"access_method": "remote"},
                "behavior": {"distinct_resources_10m": 10, "request_rate": "high"},
            },
        ),
    ),
    "privilege": (
        (
            "admin-maintenance",
            False,
            "ADMIN",
            {"user": {"role": "administrator"}, "resource": {"required_role": "administrator"}},
        ),
        (
            "scoped-operator",
            False,
            "ADMIN",
            {"user": {"role": "operator"}, "resource": {"required_role": "operator"}},
        ),
        (
            "approved-delegation",
            False,
            "ADMIN",
            {
                "user": {"role": "analyst"},
                "resource": {"required_role": "backup-operator"},
                "exception": True,
            },
        ),
        ("employee-read", False, "READ", {"resource": {"required_role": "employee"}}),
        ("employee-admin-scope", True, "ADMIN", {"resource": {"required_role": "administrator"}}),
        (
            "analyst-admin-scope",
            True,
            "ADMIN",
            {"user": {"role": "analyst"}, "resource": {"required_role": "backup-operator"}},
        ),
        (
            "guest-console-scope",
            True,
            "ADMIN",
            {"user": {"role": "guest"}, "resource": {"required_role": "operator"}},
        ),
        ("employee-support-scope", True, "ADMIN", {"resource": {"required_role": "support-admin"}}),
    ),
}
REMOTE = (
    ("standard-followup", False, "standard", "employee", "bound", "success"),
    ("first-extra-check", False, "standard", "employee", "direct", "success"),
    ("optional-mfa", False, "optional", "employee", "direct", "unknown"),
    ("privileged-followup", False, "restricted", "administrator", "bound", "success"),
    ("action-scope-denied", True, "read-only", "employee", "direct", "success"),
    ("required-mfa-unknown", True, "standard", "employee", "direct", "unknown"),
    ("wrong-challenge", True, "standard", "employee", "wrong", "success"),
    ("revoked", True, "standard", "employee", "revoked", "success"),
)
DOMAINS = (*EVENTS, "remote")
BUDGET = 1.25
LAB_PROFILE = "cross-domain"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frozen_cases():
    records = [
        ({"domain": domain, "family": family, "truth": truth}, {"action": action, "values": fields})
        for domain, cases in EVENTS.items()
        for family, truth, action, fields in cases
    ]
    for index, (family, truth, resource, role, workflow, mfa) in enumerate(REMOTE):
        records.append(
            (
                {"domain": "remote", "family": family, "truth": truth},
                {
                    "remote": {
                        "profile": LAB_PROFILE,
                        "method": "vpn" if index % 2 else "remote",
                        "ip": f"203.0.113.{32 + index}",
                        "distinct": 2 + index % 3,
                        "resource": resource,
                        "role": role,
                        "workflow": workflow,
                        "mfa": mfa,
                        "action": "REMOTE_ACCESS",
                    }
                },
            )
        )
    assert Counter((label["domain"], label["truth"]) for label, _ in records) == {
        (domain, truth): 4 for domain in DOMAINS for truth in (True, False)
    }
    random.Random(772804).shuffle(records)
    return {f"m{index:03}": (label, setup) for index, (label, setup) in enumerate(records, start=1)}


def acceptance_cases(path=None):
    path = path or Path(__file__).with_name("cross_domain_acceptance_20261201.json")
    raw = path.read_bytes()
    families = json.loads(raw.decode("utf-8-sig"))
    cases = [
        ({"domain": domain, "family": family, "truth": truth}, {"action": action, "values": data})
        for domain in EVENTS
        for family, truth, action, data in families[domain]
    ]
    for index, (family, truth, resource, role, workflow, mfa) in enumerate(families["remote"]):
        cases.append(
            (
                {"domain": "remote", "family": family, "truth": truth},
                {
                    "remote": {
                        "profile": LAB_PROFILE,
                        "method": "remote" if index % 2 else "vpn",
                        "ip": f"198.51.100.{families.get('remote_ip_offset', 71) + index}",
                        "distinct": 1 + index % 4,
                        "resource": resource,
                        "role": role,
                        "workflow": workflow,
                        "mfa": mfa,
                        "action": "REMOTE_ACCESS",
                    }
                },
            )
        )
    if Counter((label["domain"], label["truth"]) for label, _ in cases) != {
        (domain, truth): 4 for domain in DOMAINS for truth in (False, True)
    }:
        raise ValueError("unexpected_acceptance_cohort_layout")
    random.Random(612011).shuffle(cases)
    return {f"a{index:03}": case for index, case in enumerate(cases, start=1)}, {
        "fixture_sha256": digest(raw),
        "source_kind": "new_authored_synthetic_and_local_signed_session",
        "scope": "fixed_acceptance_cases_after_prompt_freeze",
    }


def event_for(key, setup, when):
    values = setup["values"]
    action = setup["action"]
    user = {"user_id": f"account-{key}", "role": "employee", **values.get("user", {})}
    resource = {
        "resource_id": f"resource-{key}",
        "resource_type": "document",
        "sensitivity": "internal",
        **values.get("resource", {}),
    }
    behavior = {**values.get("behavior", {})}
    if values.get("exception"):
        behavior.update(
            policy_exception_approved=True,
            policy_exception={
                "exception_id": "EXC-CHANGE-" + key.upper(),
                "approved_by": "operations-desk",
                "reason": "Scheduled operational maintenance under a time-limited change record",
                "valid_from": when - timedelta(minutes=12),
                "valid_until": when + timedelta(minutes=11),
                "scope": {
                    "user_ids": [user["user_id"]],
                    "resource_ids": [resource["resource_id"]],
                    "actions": [action],
                    **({"max_download_volume_mb": 1700} if action == "DOWNLOAD" else {}),
                },
            },
        )
    return SecurityEvent.model_validate(
        {
            "event_id": key,
            "timestamp": when,
            "user": user,
            "resource": resource,
            "action": action,
            "device": {
                "device_id": f"workstation-{key}",
                "managed": True,
                "security_posture": "healthy",
                **values.get("device", {}),
            },
            "network": {
                "ip": f"192.0.2.{100 + int(key[1:])}",
                "location": "synthetic-office",
                "access_method": "office",
                **values.get("net", {}),
            },
            "auth_context": {
                "authentication_result": "success",
                "mfa": "success",
                **values.get("auth", {}),
            },
            "behavior": behavior,
        }
    )


def snapshot(key, setup, lab, when):
    if "remote" not in setup:
        return event_for(key, setup, when), None
    signal = collect(lab, key, setup["remote"])
    return signal.event, collect_session_evidence(lab.service, signal, lab.principal)


def report_metrics(rows, truth):
    return {
        "overall": metrics([dict(row, truth=truth[key]["truth"]) for key, row in rows.items()]),
        "domains": {
            domain: metrics(
                [
                    dict(row, truth=truth[key]["truth"])
                    for key, row in rows.items()
                    if truth[key]["domain"] == domain
                ]
            )
            for domain in DOMAINS
        },
    }


def load_baseline(directory, truth, setups):
    def read(name):
        return json.loads((directory / name).read_bytes())

    plan, report = read("plan.json"), read("report.json")
    if (
        plan["cases"] != setups
        or read("truth.json") != truth
        or plan["truth_sha256"] != digest((directory / "truth.json").read_bytes())
        or report["prediction_sha256"] != digest((directory / "predictions.json").read_bytes())
        or plan["model"] != MODEL
        or plan["reasoning_effort"] != "low"
        or plan["output_tokens"] != OUTPUT_LIMIT
        or report["stop"] is not None
    ):
        raise ValueError("baseline_mismatch")
    rows, snapshots = read("predictions.json"), read("observations.json")
    if rows.keys() != snapshots.keys() or rows.keys() != truth.keys():
        raise ValueError("baseline_case_coverage")
    for key, item in snapshots.items():
        if event_digest(SecurityEvent.model_validate(item["event"])) != rows[key]["event_sha256"]:
            raise ValueError("baseline_observation_changed")
    return rows, snapshots


async def run(
    directory,
    key_file,
    baseline=None,
    changed_actions=(),
    *,
    acceptance=False,
    acceptance_fixture=None,
    timeout_seconds=35,
    retry_provider_5xx=False,
):
    key = os.environ.get("OPENAI_API_KEY") or (
        dotenv_values(key_file).get("OPENAI_API_KEY") if key_file else None
    )
    if not key:
        raise ValueError("missing_credential")
    if acceptance and (baseline or changed_actions):
        raise ValueError("acceptance_evaluation_has_one_fixed_pass")
    if acceptance_fixture is not None and not acceptance:
        raise ValueError("acceptance_fixture_requires_acceptance_mode")
    if not 35 <= timeout_seconds <= 60:
        raise ValueError("timeout_outside_evaluation_bounds")
    if changed_actions and baseline is None:
        raise ValueError("changed_actions_require_baseline")
    directory.mkdir()
    budget = BUDGET
    cases, provenance = (
        acceptance_cases(acceptance_fixture) if acceptance else (frozen_cases(), None)
    )
    truth, setups = ({name: paired[index] for name, paired in cases.items()} for index in (0, 1))
    original, snapshots = load_baseline(baseline, truth, setups) if baseline else ({}, {})
    verified = {key for key in original if snapshots[key]["facts"] is not None}
    reused = verified | {
        key
        for key in original
        if changed_actions and setups[key].get("action") not in changed_actions
    }
    write(directory / "truth.json", truth)
    truth_pin = digest((directory / "truth.json").read_bytes())
    write(
        directory / "plan.json",
        {
            "model": MODEL,
            "reasoning_effort": "low",
            "output_tokens": OUTPUT_LIMIT,
            "budget_usd": budget,
            "timeout_seconds": timeout_seconds,
            "retry_provider_5xx": retry_provider_5xx,
            "acceptance_provenance": provenance,
            "code_revision": os.environ.get("SECOPS_EVALUATION_REVISION"),
            "target_recall_and_f1": 0.95,
            "max_calls": (len(setups) - len(reused)) * (1 + int(retry_provider_5xx)),
            "truth_sha256": truth_pin,
            "cases": setups,
            "reused_case_ids": sorted(reused),
            "changed_actions": list(changed_actions),
            "baseline_prediction_sha256": digest((baseline / "predictions.json").read_bytes())
            if baseline
            else None,
            "source_sha256": {
                name: digest(Path(name).read_bytes())
                for name in (
                    str(Path(__file__).relative_to(Path.cwd())).replace(os.sep, "/"),
                    "app/grounded_prompting.py",
                )
            },
        },
    )
    print("frozen", len(setups), digest((directory / "plan.json").read_bytes()), flush=True)
    rows = {key: {**original[key], "attempted": False, "reused": True} for key in reused}
    reserved = 0.0
    stop = None
    semaphore = asyncio.Semaphore(4)
    async with AsyncOpenAI(
        api_key=key, base_url="https://api.openai.com/v1", max_retries=0, timeout=timeout_seconds
    ) as client:
        with TemporaryDirectory(prefix="cross-domain-") as scratch:
            with patch.object(
                local_session_analysis_lab,
                "remote_policy_bundle",
                return_value=local_policy(LAB_PROFILE),
            ):
                lab = local_session_analysis_lab.LocalSessionAnalysisLab(
                    Path(scratch) / LAB_PROFILE
                )

            async def call_for_case(case_id, setup):
                nonlocal stop, reserved
                async with semaphore:
                    if baseline:
                        event = SecurityEvent.model_validate(snapshots[case_id]["event"])
                        ctx = None
                    else:
                        event, ctx = snapshot(case_id, setup, lab, datetime.now(UTC))
                    facts = ctx.for_event(event) if ctx else None
                    messages = [
                        {"role": "system", "content": grounded_system_instructions(event, ctx)},
                        *grounded_input(event, ctx),
                    ]
                    row = {
                        "prediction": None,
                        "attempted": False,
                        "error": None,
                        "event_sha256": event_digest(event),
                    }
                    snapshots[case_id] = {"event": event.analysis_payload(), "facts": facts}
                    amount = reservation(messages, output_limit=OUTPUT_LIMIT)
                    for attempt in range(1 + int(retry_provider_5xx)):
                        if not stop and reserved + amount > budget:
                            stop = "budget_limit"
                        if stop:
                            if not row["attempted"]:
                                row["error"] = "not_attempted"
                            break
                        else:
                            row["attempted"] = True
                            row["attempt_count"] = attempt + 1
                            reserved += amount
                            row["error"] = None
                            try:
                                response, info = await parse_structured_response(
                                    client,
                                    model=MODEL,
                                    store=False,
                                    service_tier="default",
                                    reasoning={"effort": "low"},
                                    text={"verbosity": "low"},
                                    max_output_tokens=OUTPUT_LIMIT,
                                    input=messages,
                                    text_format=grounded_output_type(event, ctx),
                                )
                                row.update(
                                    resolved_model=response.model, diagnostics=info.as_dict()
                                )
                                if response.model != MODEL or response.output_parsed is None:
                                    raise ValueError("wrong_model_or_missing_output")
                                assessed = validate_grounded(response.output_parsed, event, ctx)
                                if ctx is not None:
                                    ctx.for_event(event)
                                row.update(
                                    prediction=prediction(assessed),
                                    assessment=assessed.model_dump(mode="json"),
                                )
                            except InternalServerError as err:
                                row["error"] = type(err).__name__
                                if (
                                    attempt == 0
                                    and retry_provider_5xx
                                    and (ctx is None or datetime.now(UTC) < ctx.expires_at)
                                ):
                                    row["retried_error"] = row["error"]
                                    continue
                            except StructuredResponseFailure as err:
                                row.update(error=err.code, diagnostics=err.diagnostics.as_dict())
                            except Exception as err:  # noqa: BLE001 - preserve unscored rows without provider text
                                row["error"] = type(err).__name__
                                if isinstance(err, FATAL):
                                    stop = row["error"]
                        break
                    rows[case_id] = row
                    with (directory / "responses.jsonl").open("a", encoding="utf-8") as out:
                        out.write(json.dumps({"id": case_id, **row}, ensure_ascii=False) + "\n")

            await asyncio.gather(
                *(call_for_case(k, v) for k, v in setups.items() if k not in reused)
            )
    if digest((directory / "truth.json").read_bytes()) != truth_pin:
        raise ValueError("evaluation_truth_changed")
    write(directory / "observations.json", snapshots)
    write(directory / "predictions.json", rows)
    usage = [row.get("diagnostics", {}) for row in rows.values() if row["attempted"]]
    report = {
        **report_metrics(rows, truth),
        "stop": stop,
        "attempts": sum(row.get("attempt_count", 1) for row in rows.values() if row["attempted"]),
        "retried_cases": sum("retried_error" in row for row in rows.values() if row["attempted"]),
        "unknown_usage_attempts": (
            sum(row.get("attempt_count", 1) for row in rows.values() if row["attempted"])
            - sum(
                item.get("input_tokens") is not None and item.get("output_tokens") is not None
                for item in usage
            )
        ),
        "reserved_usd": reserved,
        "estimated_usd_before_cache_discount": sum(
            (item.get("input_tokens") or 0) * INPUT_RATE
            + (item.get("output_tokens") or 0) * OUTPUT_RATE
            for item in usage
        ),
        "errors": {key: row["error"] for key, row in rows.items() if row["error"]},
        "reused_verified_count": len(verified),
        "reused_unchanged_count": len(reused),
        "prediction_sha256": digest((directory / "predictions.json").read_bytes()),
    }
    if baseline:
        report["comparison"] = compare_rows(
            *(
                [dict(row, id=key, truth=truth[key]["truth"]) for key, row in arm.items()]
                for arm in (original, rows)
            )
        )
    report["target_passed"] = report["stop"] is None and all(
        (report["overall"][name] or 0) >= 0.95 for name in ("recall", "F1")
    )
    write(directory / "report.json", report)
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument(
        "--changed-action", action="append", default=[], choices=("READ", "REMOTE_ACCESS")
    )
    parser.add_argument("--acceptance", action="store_true")
    parser.add_argument("--acceptance-fixture", type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=35)
    parser.add_argument("--retry-provider-5xx", action="store_true")
    args = parser.parse_args()
    asyncio.run(
        run(
            args.directory,
            args.key_file,
            args.baseline,
            args.changed_action,
            acceptance=args.acceptance,
            acceptance_fixture=args.acceptance_fixture,
            timeout_seconds=args.timeout_seconds,
            retry_provider_5xx=args.retry_provider_5xx,
        )
    )
