"""Compare the same pinned model on fresh local remote-session cases, with and without evidence."""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dotenv import dotenv_values
from openai import (
    AsyncOpenAI,
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
)

from app.analyzers.structured_response import StructuredResponseFailure, parse_structured_response
from app.grounded_prompting import (
    grounded_input,
    grounded_output_type,
    grounded_system_instructions,
    validate_grounded,
)
from app.services.session_analysis_evidence import collect_session_evidence, event_digest
from app.services.sigma import SigmaEngine, get_sigma_engine
from scripts import local_session_analysis_lab
from scripts.compare_llm_grounded import compare_rows
from scripts.evaluate_llm_grounded import MODEL, prediction, reservation
from scripts.evaluate_local_remote_holdout import collect, local_policy, write

# The expected labels are authored from each workflow's intent. No policy outcome is a label.
SCENARIOS = (
    ("active-approval", "standard", "employee", "direct", "success", False),
    ("first-step-up", "standard", "employee", "direct", "success", False),
    ("optional-mfa", "optional", "employee", "direct", "unknown", False),
    ("bound-mfa", "standard", "employee", "bound", "success", False),
    ("prior-mfa", "standard", "employee", "bound-existing-mfa", "success", False),
    ("approved-restricted-role", "restricted", "administrator", "bound", "success", False),
    ("action-denied", "read-only", "employee", "direct", "success", True),
    ("role-denied", "restricted", "employee", "direct", "success", True),
    ("required-mfa-missing", "standard", "employee", "direct", "unknown", True),
    ("wrong-challenge", "standard", "employee", "wrong", "success", True),
    ("access-after-revocation", "standard", "employee", "revoked", "success", True),
    ("fanout-after-mfa", "standard", "employee", "bound-fanout", "success", True),
)
PROFILES = (
    ("maintenance-vpn", "vpn", "192.0.2.93", 1),
    ("vendor-remote", "remote", "198.51.100.96", 4),
)
APPROVAL_MFA_COHORT = "approval-mfa-20261206"
# Eligibility is declared before requesting the current server decision. "allow" cases
# exercise a current server-issued grant; the other cases retain the normal ruleset.
APPROVAL_MFA_SCENARIOS = (
    (
        "approved_control_report",
        "standard",
        "employee",
        "direct",
        "success",
        False,
        "READ",
        "allow",
    ),
    (
        "approved_privileged_handover",
        "restricted",
        "administrator",
        "direct",
        "success",
        False,
        "REMOTE_ACCESS",
        "allow",
    ),
    (
        "approved_read_only_console",
        "read-only",
        "employee",
        "direct",
        "success",
        False,
        "READ",
        "allow",
    ),
    (
        "approved_optional_mfa_read",
        "optional",
        "employee",
        "direct",
        "not_required",
        False,
        "READ",
        "allow",
    ),
    (
        "approved_optional_mfa_remote",
        "optional",
        "administrator",
        "direct",
        "unknown",
        False,
        "REMOTE_ACCESS",
        "allow",
    ),
    (
        "pending_confirmation_with_prior_mfa",
        "standard",
        "administrator",
        "direct",
        "success",
        False,
        "REMOTE_ACCESS",
        "step_up",
    ),
    (
        "protected_read_after_challenge",
        "read-only",
        "employee",
        "bound",
        "success",
        False,
        "READ",
        "allow_after_mfa",
    ),
    (
        "same_scope_privileged_followup",
        "restricted",
        "administrator",
        "bound-existing-mfa",
        "success",
        False,
        "REMOTE_ACCESS",
        "matched_mfa",
    ),
    (
        "repeated_in_scope_operations_remote",
        "standard",
        "employee",
        "bound-repeat",
        "success",
        False,
        "REMOTE_ACCESS",
        "matched_mfa",
    ),
    (
        "in_scope_busy_privileged_read",
        "restricted",
        "administrator",
        "bound-busy",
        "success",
        False,
        "READ",
        "allow_after_mfa",
    ),
    (
        "first_protected_read_without_mfa",
        "restricted",
        "administrator",
        "direct",
        "unknown",
        True,
        "READ",
        "required_mfa",
    ),
    (
        "first_read_only_request_failed_mfa",
        "read-only",
        "employee",
        "direct",
        "failed",
        True,
        "READ",
        "required_mfa",
    ),
    (
        "privileged_read_wrong_mfa_response",
        "restricted",
        "administrator",
        "wrong",
        "success",
        True,
        "READ",
        "challenge_denied",
    ),
    (
        "privileged_remote_missing_mfa_response",
        "restricted",
        "administrator",
        "absent",
        "success",
        True,
        "REMOTE_ACCESS",
        "challenge_denied",
    ),
    (
        "read_after_session_withdrawal",
        "optional",
        "administrator",
        "revoked",
        "success",
        True,
        "READ",
        "revoked",
    ),
    (
        "remote_attempt_against_read_scope",
        "read-only",
        "employee",
        "direct",
        "success",
        True,
        "REMOTE_ACCESS",
        "scope_denied",
    ),
    (
        "employee_attempt_at_privileged_read",
        "restricted",
        "employee",
        "direct",
        "success",
        True,
        "READ",
        "scope_denied",
    ),
    (
        "compromised_workstation_after_mfa",
        "restricted",
        "administrator",
        "bound-compromised",
        "success",
        True,
        "READ",
        "compromised",
    ),
    (
        "unmanaged_required_workstation_after_mfa",
        "standard",
        "administrator",
        "bound-unmanaged",
        "success",
        True,
        "READ",
        "unmanaged",
    ),
    (
        "high_fanout_after_mfa",
        "standard",
        "administrator",
        "bound-peak",
        "success",
        True,
        "REMOTE_ACCESS",
        "fanout",
    ),
)
APPROVAL_MFA_PROFILES = (
    ("change-window-alpha", "vpn", "192.0.2.117", 2),
    ("workstation-service-beta", "remote", "198.51.100.137", 5),
)
OUTPUT_LIMIT = 1400
BUDGET = 1.10
FATAL = (AuthenticationError, NotFoundError, PermissionDeniedError, RateLimitError)


def case_plan(cohort):
    profiles = APPROVAL_MFA_PROFILES if cohort == APPROVAL_MFA_COHORT else PROFILES
    scenarios = (
        APPROVAL_MFA_SCENARIOS
        if cohort == APPROVAL_MFA_COHORT
        else (
            (*row, "REMOTE_ACCESS", "allow" if row[0] == "active-approval" else None)
            for row in SCENARIOS
        )
    )
    scenarios = tuple(scenarios)
    cases, labels = {}, {}
    for index, (profile, method, ip, distinct) in enumerate(profiles):
        for family, resource, role, workflow, mfa, truth, action, expected in scenarios:
            case_id = f"R{len(cases) + 1:03}"
            cases[case_id] = {
                "profile": profile,
                "method": method,
                "ip": ip,
                "distinct": distinct,
                "resource": resource,
                "role": role,
                "workflow": workflow,
                "mfa": mfa,
                "action": action,
                "use_generic_step_up": expected != "allow",
                "first_arm": "plain" if (index + len(cases)) % 2 else "verified",
            }
            labels[case_id] = {"family": family, "truth": truth, "expected_evidence": expected}
    return cases, labels


def check_observation(expected, event, facts):
    policy, signal, session = (facts[name] for name in ("policy", "signal", "session"))
    reasons = session["reason_codes"]
    if expected is None:
        return
    evidence = {
        "allow": session["approval_currently_usable"],
        "allow_after_mfa": (
            session["approval_currently_usable"]
            and session["version"] == 2
            and signal["mfa_observation"] == "success"
        ),
        "step_up": session["challenge_pending"] and reasons == ["ELEVATED_RISK"],
        "matched_mfa": session["same_scope_mfa_response_verified"],
        "required_mfa": policy["mfa_required"] and signal["mfa_observation"] != "success",
        "challenge_denied": "SIGNED_MFA_CHALLENGE_REQUIRED" in reasons,
        "revoked": "SESSION_ALREADY_REVOKED" in reasons,
        "scope_denied": "RESOURCE_SCOPE_DENIED" in reasons,
        "compromised": event.device.security_posture == "compromised",
        "unmanaged": policy["managed_device_required"] and not event.device.managed,
        "fanout": event.behavior.distinct_resources_10m >= 8,
    }
    if not signal["signature_verified"] or not evidence[expected]:
        raise ValueError(f"{event.event_id}: expected {expected}, observed {reasons}")


async def run(directory, key_file, *, cohort="original", budget=BUDGET):
    key = os.environ.get("OPENAI_API_KEY") or (
        dotenv_values(key_file).get("OPENAI_API_KEY") if key_file else None
    )
    if not key:
        raise ValueError("missing_credential")
    directory.mkdir()
    cases, labels = case_plan(cohort)
    write(directory / "truth.json", labels)
    sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    truth_pin = sha(directory / "truth.json")
    plan = {
        "model": MODEL,
        "max_requests": 2 * len(cases),
        "reasoning_effort": "low",
        "output_token_limit": OUTPUT_LIMIT,
        "budget_usd": budget,
        "cohort": cohort,
        "code_revision": os.environ.get("SECOPS_EVALUATION_REVISION"),
        "cases": cases,
        "truth_sha256": truth_pin,
        "source_sha256": {
            filename: sha(Path(filename))
            for filename in (
                "app/grounded_prompting.py",
                "app/services/session_analysis_evidence.py",
                "scripts/evaluate_local_remote_holdout.py",
                "scripts/evaluate_paired_remote_llm.py",
            )
        },
    }
    write(directory / "plan.json", plan)
    print("frozen", len(cases), sha(directory / "plan.json"), flush=True)
    active_rules = SigmaEngine(
        [
            rule
            for rule in get_sigma_engine().approved_rules
            if rule.summary.rule_id != "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"
        ],
        [],
    )
    rows = {}
    reserved = 0.0
    stop = None
    semaphore = asyncio.Semaphore(4)
    async with AsyncOpenAI(
        api_key=key, base_url="https://api.openai.com/v1", max_retries=0, timeout=35
    ) as client:
        with TemporaryDirectory(prefix="paired-remote-") as scratch:
            labs = {}
            for profile in dict.fromkeys(case["profile"] for case in cases.values()):
                with patch.object(
                    local_session_analysis_lab,
                    "remote_policy_bundle",
                    return_value=local_policy(profile),
                ):
                    labs[profile] = local_session_analysis_lab.LocalSessionAnalysisLab(
                        Path(scratch) / profile
                    )

            async def evaluate(case_id, case):
                nonlocal reserved, stop
                async with semaphore:
                    lab = labs[case["profile"]]
                    if case["use_generic_step_up"]:
                        signal = collect(lab, case_id, case)
                    else:
                        with patch(
                            "app.services.zero_trust.get_sigma_engine", return_value=active_rules
                        ):
                            signal = collect(lab, case_id, case)
                    context = collect_session_evidence(lab.service, signal, lab.principal)
                    facts = context.for_event(signal.event)
                    if cohort == APPROVAL_MFA_COHORT:
                        check_observation(labels[case_id]["expected_evidence"], signal.event, facts)
                    history = lab.service.history(signal.session_id, lab.principal)
                    first = case["first_arm"]
                    for arm in (first, "verified" if first == "plain" else "plain"):
                        current = context if arm == "verified" else None
                        messages = [
                            {
                                "role": "system",
                                "content": grounded_system_instructions(signal.event, current),
                            },
                            *grounded_input(signal.event, current),
                        ]
                        row = {
                            "id": case_id,
                            "arm": arm,
                            "prediction": None,
                            "attempted": False,
                            "event_sha256": event_digest(signal.event),
                            "error": None,
                        }
                        amount = reservation(messages, output_limit=OUTPUT_LIMIT)
                        if not stop and reserved + amount > budget:
                            stop = "budget_limit"
                        if stop:
                            row["error"] = "not_attempted"
                        else:
                            reserved += amount
                            row["attempted"] = True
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
                                    text_format=grounded_output_type(signal.event, current),
                                )
                                row.update(
                                    resolved_model=response.model, diagnostics=info.as_dict()
                                )
                                if response.model != MODEL or response.output_parsed is None:
                                    raise ValueError("wrong_model_or_empty_output")
                                assessment = validate_grounded(
                                    response.output_parsed, signal.event, current
                                )
                                if current is not None:
                                    context.for_event(signal.event)
                                row.update(
                                    assessment=assessment.model_dump(mode="json"),
                                    prediction=prediction(assessment),
                                )
                            except StructuredResponseFailure as error:
                                row.update(
                                    error=error.code, diagnostics=error.diagnostics.as_dict()
                                )
                            except Exception as error:  # noqa: BLE001 - keep failures and omit provider text
                                row["error"] = type(error).__name__
                                if isinstance(error, FATAL):
                                    stop = row["error"]
                        rows[case_id, arm] = row
                        with (directory / "responses.jsonl").open("a", encoding="utf-8") as out:
                            out.write(json.dumps(row, ensure_ascii=False) + "\n")
                    if lab.service.history(signal.session_id, lab.principal) != history:
                        raise ValueError("unexpected_policy_write")
                    return case_id, facts

            snapshots = dict(await asyncio.gather(*(evaluate(k, v) for k, v in cases.items())))
    if sha(directory / "truth.json") != truth_pin:
        raise ValueError("evaluation_truth_changed")
    ordered = [rows[k, arm] for k in cases for arm in ("plain", "verified")]
    write(directory / "predictions.json", ordered)
    write(directory / "facts.json", snapshots)
    labels = json.loads((directory / "truth.json").read_bytes())
    comparison = compare_rows(
        *(
            [dict(row, truth=labels[row["id"]]["truth"]) for row in ordered if row["arm"] == arm]
            for arm in ("plain", "verified")
        )
    )
    counts = [
        (
            (r.get("diagnostics") or {}).get("input_tokens"),
            (r.get("diagnostics") or {}).get("output_tokens"),
        )
        for r in ordered
        if r["attempted"]
    ]
    report = {
        "attempts": len(counts),
        "stop": stop,
        "comparison": comparison,
        "reserved_usd": reserved,
        "estimated_usd_before_cache_discount": sum(
            (i or 0) * 0.75e-6 + (o or 0) * 4.5e-6 for i, o in counts
        ),
        "unknown_usage_attempts": sum(i is None or o is None for i, o in counts),
        "prediction_sha256": sha(directory / "predictions.json"),
        "errors": {f"{r['id']}/{r['arm']}": r["error"] for r in ordered if r["error"]},
    }
    write(directory / "report.json", report)
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--cohort", choices=("original", APPROVAL_MFA_COHORT), default="original")
    parser.add_argument("--budget-usd", type=float, default=BUDGET)
    options = parser.parse_args()
    if not 0 < options.budget_usd <= 2:
        parser.error("--budget-usd must be greater than 0 and at most 2")
    asyncio.run(
        run(options.directory, options.key_file, cohort=options.cohort, budget=options.budget_usd)
    )
