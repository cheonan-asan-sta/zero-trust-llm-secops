"""Evaluate the frozen WordPress login detector on new real loopback requests."""

import argparse
import json
from collections import Counter
from pathlib import Path
from secrets import token_hex

import httpx

from app.services.login_delivery_spool import LoginRetryPolicy
from app.services.sqlite_audit import SQLiteAuditStore
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_apache_transfer import forecast, frozen_model
from scripts.evaluate_wp_public_read_history import guarded
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.web_residual import WebResidualRefinement
from scripts.run_wordpress_login_delivery_acceptance import (
    SUBJECT,
    TENANT,
    analysis_api,
    delivery_environment,
    wait_healthy,
)
from scripts.run_wordpress_login_evidence import access_only_rows, capture_logins, run_fixture
from scripts.wordpress_login_collector import WordPressLoginCollector, digest, records

PLAN = Path("tests/fixtures/wordpress-login-holdout.json")
POLICY = Path("scripts/fixtures/wordpress_login_holdout_policy.php")
MODEL_INPUTS = (
    Path("app/services/wordpress_login_evidence.py"),
    Path("app/wordpress_login_models.py"),
    Path("app/main.py"),
    Path("scripts/wordpress_login_collector.py"),
    Path("scripts/evaluate_public_apache_transfer.py"),
    Path("scripts/fixtures/wordpress_login_telemetry.php"),
    Path("scripts/run_wordpress_login_evidence.py"),
    Path("scripts/run_wordpress_login_delivery_acceptance.py"),
)


def prepare(plan):
    families = plan["families"]
    names = [item["name"] for item in families]
    if len(names) != len(set(names)) or Counter(item["label"] for item in families) != {
        True: 8,
        False: 8,
    }:
        raise ValueError("unexpected holdout case definitions")
    accounts, cases, submissions = {}, {}, []
    for round_index in range(plan["repetitions_per_family"]):
        offset = round_index % len(families)
        for index, family in enumerate(families[offset:] + families[:offset]):
            user = f"holdout_{round_index:02}_{index:02}"
            pwd = token_hex(24)
            accounts[user] = {
                "password": pwd,
                "role": family["role"],
                "policy": {
                    field: family[field] for field in ("required_role", "from", "until", "enabled")
                },
            }
            for precursor in range(family.get("prior_invalid", 0)):
                case = f"{user}_before_{precursor}"
                cases[case] = {"family": family["name"], "label": None}
                submissions.append((case, user, token_hex(24), "", 200))
            cases[user] = {"family": family["name"], "label": family["label"]}
            entered = token_hex(24) if family["typo"] else pwd
            submissions.append((user, user, entered, family["fault"], family["status"]))
    return accounts, cases, submissions


def observe(site, web_port, bridge, submissions):
    root = site.parent
    port, key, api_key, origin, audit, env, sources, spool_path = delivery_environment(root)
    observed, decisions = {}, {}
    with (
        analysis_api(root, port, env),
        httpx.Client(
            base_url=origin, headers={"X-API-Key": api_key}, timeout=12, trust_env=False
        ) as client,
    ):
        wait_healthy(client)
        collector = WordPressLoginCollector(
            client,
            spool_path,
            tenant=TENANT,
            subject=SUBJECT,
            signing_key=key,
            retry_policy=LoginRetryPolicy(base_delay=0.1, max_delay=1, success_interval=0),
        )
        for start in range(0, len(submissions), 8):
            ids = capture_logins(site, web_port, bridge, submissions[start : start + 8])
            observed.update(ids)
            if collector.collect(*sources) != len(ids) or collector.flush_pending() != len(ids):
                raise RuntimeError("holdout delivery missing or duplicated a local event")
            for request_id in ids.values():
                response = client.get(f"/results/wp-login-{request_id}")
                response.raise_for_status()
                data = response.json()
                review = data["wordpress_login_review"]
                if review["evidence_state"] != "verified" or review["request_id"] != request_id:
                    raise RuntimeError("local correlation unverified or mismatched")
                decisions[request_id] = review | {
                    "human_review": data["assessment"]["requires_human_review"]
                }
        if collector.collect(*sources) != 0 or collector.spool.next_attempt() is not None:
            raise RuntimeError("re-scan created duplicate delivery")

    entries, auth, errors = records(sources[0]), records(sources[1]), records(sources[2], php=True)
    commissioned = set(observed.values())
    if (
        len(commissioned) != len(submissions)
        or set(entries) != commissioned
        or set(auth) != commissioned
        or set(errors) - commissioned
        or any(len(rows) != 1 for data in (entries, auth, errors) for rows in data.values())
        or SQLiteAuditStore(audit).integrity()["verified_lines"] != len(commissioned)
    ):
        raise RuntimeError("unexpected number of source or audit records for the holdout")
    for request_id in commissioned:
        expected = digest([entries[request_id][0], auth[request_id], errors[request_id]])
        if decisions[request_id]["records_sha256"] != expected:
            raise RuntimeError("API proof and native WordPress records differ")
    return observed, decisions, entries, auth, errors


def merge_login_advisory(baseline, isolated, outcome, verified_account, intrinsic_alert):
    """De-escalate only shared-client alerts with corroborated authentication."""
    if outcome in {"policy_denied", "repeated_invalid"}:
        return True
    if (
        outcome in {"accepted", "service_fault_after_authentication"}
        and verified_account
        and isolated is False
        and not intrinsic_alert
    ):
        return False
    return baseline


def score(cases, captured, model):
    observed, decisions, entries, auth, errors = captured
    ordered = [entries[key][0] for key in observed.values()]
    rows = access_only_rows(ordered)
    access_scores = list(forecast(model, WebResidualRefinement(model), rows, digest(rows)))
    # Counterfactual only: each request receives no earlier client's activity.
    isolated_scores = [
        next(forecast(model, WebResidualRefinement(model), [row], digest([row])))["after"]
        for row in rows
    ]
    matrix = {
        key: counts()
        for key in (
            "status_only",
            "frozen_detector",
            "frozen_with_evidence",
            "guarded_login_evidence",
            "live_api_review",
        )
    }
    rows_report = []
    lost, new_false = 0, 0
    for (case, key), entry, line, score_row, isolated in zip(
        observed.items(),
        ordered,
        rows,
        access_scores,
        isolated_scores,
        strict=True,
    ):
        baseline = score_row["after"]
        if type(baseline) is not bool:
            raise RuntimeError("frozen detector returned an indeterminate result")
        api = decisions[key]
        evidence = api["disposition"]
        if evidence in {"policy_denied", "repeated_invalid"}:
            enriched = True
        elif evidence == "service_fault_after_authentication":
            enriched = False
        else:
            enriched = baseline
        scoped = merge_login_advisory(
            baseline,
            isolated,
            evidence,
            isinstance(auth[key][0].get("account_key"), str),
            guarded(line),
        )
        fixed = cases[case]
        truth = fixed["label"]
        status = entry["status"]
        actual = {
            "status_only": status == 503,
            "frozen_detector": baseline,
            "frozen_with_evidence": enriched,
            "guarded_login_evidence": scoped,
            "live_api_review": api["human_review"],
        }
        if truth is not None:
            for mode, verdict in actual.items():
                record(matrix[mode], truth, verdict)
            lost += truth and baseline and not enriched
            new_false += not truth and not baseline and enriched
        rows_report.append(
            {
                "case": case,
                **fixed,
                "status": status,
                "request_id_sha256": digest(key),
                "app_outcome": auth[key][0]["outcome"],
                "server_error": errors[key][0]["reason"] if errors[key] else None,
                "predictions": actual,
                "api_disposition": evidence,
                "isolated_frozen_alert": isolated,
            }
        )
    all_metrics = {mode: metrics(values) for mode, values in matrix.items()}
    return {
        "metrics": all_metrics,
        "targets": {mode: thresholds(values) for mode, values in all_metrics.items()},
        "lost_existing_frozen_detections": lost,
        "new_false_positives_vs_frozen": new_false,
        "verified_request_ids": len(rows_report),
        "audit_entries": len(rows_report),
        "cases": rows_report,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "helper", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--plan", type=Path, default=PLAN)
    parser.add_argument("--xampp", type=Path, default=Path("C:/xampp"))
    args = parser.parse_args()
    plan = read(args.plan)
    accounts, cases, submissions = prepare(plan)
    model, pins = frozen_model()
    input_paths = (args.plan, POLICY, Path(__file__), *MODEL_INPUTS)
    manifest = {str(path): fingerprint(path) for path in input_paths}
    write(
        args.output.with_suffix(".plan.json"),
        {
            "manifest": manifest,
            "package_sha256": fingerprint(args.package),
            "planned_cases": cases,
            "model_pins": pins,
        },
    )

    def setup(site):
        (site.parent / "wp-holdout-accounts.json").write_text(
            json.dumps(accounts), encoding="utf-8"
        )
        (site / "zt-holdout-policy.php").write_bytes(POLICY.read_bytes())
        with (site / "zt-login.php").open("a", encoding="utf-8") as stream:
            stream.write("\nrequire __DIR__.'/zt-holdout-policy.php';\n")

    captured = run_fixture(
        args.package,
        args.helper,
        args.xampp,
        setup_extra=setup,
        local_exercise=lambda site, port, bridge: observe(site, port, bridge, submissions),
    )
    if manifest != {str(path): fingerprint(path) for path in input_paths}:
        raise RuntimeError("holdout inputs changed after being sealed")
    write(
        args.output,
        {
            **score(cases, captured, model),
            "plan_sha256": fingerprint(args.output.with_suffix(".plan.json")),
            "scenario_plan_sha256": manifest[str(args.plan)],
            "scope": "controlled local WordPress policy enforcement; not public site transfer",
            "paid_api_calls": 0,
            "historical_requests_replayed": 0,
        },
    )


if __name__ == "__main__":
    main()
