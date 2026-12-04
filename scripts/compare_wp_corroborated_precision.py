"""Combine sealed, regression-checked WordPress benchmark candidates on the same fixed rows."""

import argparse
from pathlib import Path

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_wp_legacy_empty_statistics import holdout
from scripts.evaluate_wp_response_disclosure import labels, measured, publisher_digest


def accept_run(directory, source_sha, baseline_sha, *, mode):
    files = {"plan", "predictions" if mode == "legacy" else "candidates"}
    seal = read(directory / "seal.json")
    if set(seal) != files or any(fingerprint(directory / f"{name}.json") != seal[name] for name in files):
        raise ValueError("component capture seal did not match")
    plan = read(directory / "plan.json")
    if (plan["source_sha256"] != source_sha or plan["baseline_sha256"] != baseline_sha
            or plan["target_labels_opened"] is not False or plan["requests_replayed"] or plan["provider_calls"]):
        raise ValueError("component used different benchmark inputs")
    report = read(directory / "report.json")
    part = report["scores" if mode == "legacy" else "all_candidates_comparison"]
    movement = part["transitions"]
    if (report["provider_calls"] or report["requests_replayed"] or movement["lost_existing_detections"]
            or movement["new_false_positives"] or movement["recovered_threats"]):
        raise ValueError("component contains a disallowed prediction change")
    return movement["removed_false_positives"], {
        name:fingerprint(directory / name) for name in ("plan.json", "seal.json", "report.json")
    }


def legacy_changes(original, rows):
    selected = set()
    for (i, _, prior, group), (row_id, before, after, key) in zip(original, rows, strict=True):
        if (i, prior, group) != (row_id, before, key):
            raise ValueError("legacy rows differ from fixed anchor")
        if before is not after:
            if before is not True or after is not False:
                raise ValueError("unexpected legacy prediction change")
            selected.add(i)
    return selected


def candidate_changes(rows, original, protected):
    selected = set()
    for i, before, reason in rows:
        if i in selected or i in protected or before is not True or original.get(i) is not True or not reason:
            raise ValueError("candidate reaches a protected or unfrozen row")
        selected.add(i)
    return selected


def combine(args):
    source_sha = publisher_digest(args.source)
    base_sha = fingerprint(args.previous)
    original, protected = holdout(args.partitions, args.previous, args.protected)
    states = {i: old for i, _, old, _ in original}
    num, legacy_pins = accept_run(args.legacy, source_sha, base_sha, mode="legacy")
    cleared = legacy_changes(original, read(args.legacy / "predictions.json"))
    if protected & cleared or num != len(cleared):
        raise ValueError("legacy movement does not explain every change")
    evidence = {"legacy": {"sha256":legacy_pins, "changed":num}}
    for stage, folder in enumerate(args.candidates, 1):
        count, pins = accept_run(folder, source_sha, base_sha, mode="candidate")
        new = candidate_changes(read(folder / "candidates.json"), states, protected)
        if count != len(new):
            raise ValueError("component movement does not explain every change")
        evidence[f"candidate_{stage}"] = {"sha256":pins, "changed":count, "already_counted":len(new & cleared)}
        cleared.update(new)
    truth = labels(args.source, set(states))
    rows = [[i, old, False if i in cleared else old, group] for i, _, old, group in original]
    outcomes = measured((truth[i], before, after, group) for i, before, after, group in rows)
    movement = outcomes["transitions"]
    if movement != {"lost_existing_detections":0, "new_false_positives":0,
                    "recovered_threats":0, "removed_false_positives":len(cleared)}:
        raise ValueError("row-level comparison does not satisfy the regression constraints")
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    write(out / "predictions.json", rows)
    write(out / "report.json", {
        "source_sha256":source_sha, "baseline_sha256":base_sha, "components":evidence,
        "protected_alerts_preserved":len(protected), "scores":outcomes, "provider_calls":0, "requests_replayed":0,
    })
    write(out / "gate-report.json", {
        "metrics":{"baseline":outcomes["rows"]["baseline"], "combined":outcomes["rows"]["candidate"]},
        "changes_to_combined":{"baseline":{
            "additional_detections":movement["recovered_threats"],
            "lost_detections":movement["lost_existing_detections"],
            "cleared_false_positives":movement["removed_false_positives"],
            "new_false_positives":movement["new_false_positives"],
        }},
        "provider_calls":0,
    })
    print(outcomes["goal"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "partitions", "previous", "protected", "output", "legacy"):
        cli.add_argument(key, type=Path)
    cli.add_argument("candidates", type=Path, nargs="+")
    combine(cli.parse_args())
