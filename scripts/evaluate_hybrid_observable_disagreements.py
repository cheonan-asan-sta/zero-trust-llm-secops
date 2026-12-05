"""Measure Hybrid disagreements using typed observations and held-out scenario families."""

import argparse
import asyncio
import hashlib
from collections import Counter, defaultdict
from pathlib import Path

from scripts.compare_llm_grounded import compare_rows
from scripts.evaluate_llm_grounded import metrics
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.replay_hybrid_development import load_published, replay_arm

SOURCE = "docs/infrastructure-results/llm-development360-20261117.json"


def family_partitions(rows):
    domains = defaultdict(set)
    for row in rows:
        domains[row["domain"]].add(row["family_id"])
    roles = {}
    for families in domains.values():
        if len(families) != 6 or any(family in roles for family in families):
            raise ValueError("unexpected scenario family population")
        ordered = sorted(families, key=lambda family: hashlib.sha256(family.encode()).digest())
        roles.update(zip(ordered, ("fit", "fit", "fit", "calibration", "evaluation", "evaluation"), strict=True))
    return roles


def projection(event, assessment, *, rich):
    common = (
        event.action, assessment["violation_type"], tuple(sorted(assessment["evidence"])),
        event.auth_context.authentication_result, event.auth_context.mfa,
        event.user.active, event.device.managed, event.device.security_posture,
        event.network.location_anomaly,
        event.resource.required_role is None or event.user.role == event.resource.required_role,
    )
    if not rich:
        return common
    return (*common, event.network.access_method, event.resource.sensitivity,
            event.behavior.new_device, event.behavior.unusual_time, event.behavior.request_rate)


def corroborated(fit, calibration):
    fit_normal = defaultdict(set)
    fit_threat = set()
    for key, family, truth in fit:
        if truth:
            fit_threat.add(key)
        else:
            fit_normal[key].add(family)
    ordinary = {key for key, support in fit_normal.items() if len(support) >= 2} - fit_threat
    seen = {key for key, _, threat in calibration if not threat}
    protected = {key for key, _, threat in calibration if threat}
    return ordinary & seen - protected


def run(output):
    source = Path(SOURCE)
    source_sha = fingerprint(source)
    _, _, records, cases = load_published(source)
    families = family_partitions(records)
    rule = {item["id"]: item for item in asyncio.run(replay_arm(records, cases, mode="rule"))}
    current = asyncio.run(replay_arm(records, cases, mode="hybrid_review_all"))
    selected, counters = {}, {}
    for name, rich in (("typed_observations", False), ("with_behavior_context", True)):
        eligible, development = {}, {"fit": [], "calibration": []}
        for candidate in current:
            identifier = candidate["id"]
            prior = rule[identifier]
            if not (prior["prediction"] is True and candidate["prediction"] is True
                    and candidate["source_LLM_prediction"] is False
                    and candidate["source_LLM_error"] is None):
                continue
            key = projection(cases[identifier].event, prior["assessment"], rich=rich)
            role = families[candidate["family_id"]]
            if role == "evaluation":
                eligible[identifier] = key
            else:
                development[role].append((key, candidate["family_id"], candidate["truth"]))
        ordinary = corroborated(development["fit"], development["calibration"])
        selected[name] = {identifier for identifier, key in eligible.items() if key in ordinary}
        counters[name] = {"corroborated_projections": len(ordinary),
                          "projected_evaluation_rows": len(eligible)}
    output.mkdir(parents=True)
    plan_path, prediction_path = output / "plan.json", output / "predictions.json"
    write(plan_path, {
        "source_sha256": source_sha, "family_roles": dict(Counter(families.values())),
        "partition_sha256": hashlib.sha256(
            repr(sorted(families.items())).encode()
        ).hexdigest(),
        "runner_sha256": fingerprint(Path(__file__)), "profiles": counters,
        "scope": "frozen synthetic replay; typed event observations do not assert verified approval",
        "provider_calls": 0,
    })
    evaluation = [row for row in current if families[row["family_id"]] == "evaluation"]
    write(prediction_path, {
        name: [{"id": row["id"], "prediction": False if row["id"] in cleared else row["prediction"]}
               for row in evaluation]
        for name, cleared in selected.items()
    })
    plan_sha, prediction_sha = fingerprint(plan_path), fingerprint(prediction_path)
    write(output / "seal.json", {"plan_sha256": plan_sha, "prediction_sha256": prediction_sha})
    if (fingerprint(source) != source_sha or fingerprint(plan_path) != plan_sha
            or fingerprint(prediction_path) != prediction_sha):
        raise ValueError("frozen Hybrid disagreements changed")
    reference = [{key: row[key] for key in ("id", "domain", "family_id", "truth", "prediction", "error")}
                 for row in evaluation]
    comparison = {}
    for name, predictions in read(prediction_path).items():
        rows = []
        for before, after in zip(reference, predictions, strict=True):
            if before["id"] != after["id"]:
                raise ValueError("Hybrid assessment order changed")
            rows.append({**before, "prediction": after["prediction"]})
        comparison[name] = compare_rows(reference, rows)
    write(output / "report.json", {
        "evaluation_rows": len(evaluation), "baseline": metrics(reference), "comparisons": comparison,
        "provider_calls": 0,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output)
