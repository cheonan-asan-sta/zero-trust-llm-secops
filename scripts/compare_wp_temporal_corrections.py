"""Combine sealed corrections for ModSec-WP and score each against the identical chronological cohort."""

import argparse
from pathlib import Path

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.f1_lab.native_bayes import counts, metrics, record

SOURCE_SHA = "f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d"
PARTITION_SHA = "595a9bc03c4353c2bb3333ddc9708a4e62e44181fcf6de5b6eddf1138544c7af"
PRIOR_SHA = "bf59a1bae51dbf2995a85b2d71bba965a936723cfd8c6e36d3734ca73c6dc0aa"
LEGACY_RUNNER = "ca9017596f8d6a6a3742561e5f2ffc908f8f189058a9a40afda847f43edffb67"
LABELS = {"normal", "sqli", "xss", "rce", "bruteforce", "fileinclusion-ldf"}


def sealed(directory):
    seal = read(directory / "seal.json")
    for filename, field in (("plan.json", "plan_sha256"), ("predictions.json", "prediction_sha256")):
        if fingerprint(directory / filename) != seal[field]:
            raise ValueError(f"unsealed {filename}")
    return read(directory / "plan.json"), read(directory / "predictions.json"), seal


def overlay(prior, alternatives):
    if len(prior) != 4:
        raise ValueError("invalid prior observation")
    ordinal, _, old, group = prior
    proposals = []
    for component in alternatives:
        if len(component) == 5:
            n, previous, after, key, contributors = component
            if not isinstance(contributors, list) or len(contributors) < 2:
                raise ValueError("invalid nested correction")
            reproduced = overlay(prior, [[n, previous, vote, key] for vote in contributors])
            if reproduced[2] is not after:
                raise ValueError("nested decision does not match its contributors")
        else:
            n, previous, after, key = component
        if n != ordinal or previous is not old or key != group:
            raise ValueError("input predictions do not share the same ordered baseline")
        if type(after) is not bool and after is not None:
            raise ValueError("invalid decision")
        proposals.append(after)
    changes = {p for p in proposals if p is not old}
    if len(changes) > 1:
        raise ValueError("contradictory corrections")
    return [ordinal, old, next(iter(changes), old), group, proposals]


def distinct_votes(keys, votes):
    result = {}
    for key, vote in zip(keys, votes, strict=True):
        if key in result and result[key] is not vote:
            raise ValueError("identical prediction digest has different decisions")
        result[key] = vote
    return result


def capture(baseline, inputs, output):
    if len(inputs) < 2 or fingerprint(baseline / "partitions.json") != PARTITION_SHA:
        raise ValueError("expected at least two compatible inputs and the fixed partition")
    _, prior, prior_seal = sealed(baseline)
    if prior_seal["prediction_sha256"] != PRIOR_SHA:
        raise ValueError("unexpected prior decisions")
    ordinals = read(baseline / "partitions.json")["partitions"]["evaluation"]
    if [r[0] for r in prior] != ordinals or len(set(ordinals)) != 27244:
        raise ValueError("baseline cohort differs")
    components, seals = [], []
    for directory in inputs:
        plan, predictions, seal = sealed(directory)
        if (plan.get("source_sha256") != SOURCE_SHA or not any(
                plan.get(k) == PARTITION_SHA for k in ("partition_sha256", "partitions_sha256"))
                or not any(plan.get(k) == PRIOR_SHA for k in ("prior_sha256", "retained_prediction_sha256"))
                or seal in seals):
            raise ValueError("incompatible or duplicate candidate")
        components.append(predictions)
        seals.append(seal)
    table = [overlay(parent, candidates) for parent, *candidates in zip(prior, *components, strict=True)]
    output.mkdir(parents=True, exist_ok=False)
    write(output / "predictions.json", table)
    write(output / "plan.json", {"source_sha256": SOURCE_SHA, "partition_sha256": PARTITION_SHA,
          "prior_sha256": PRIOR_SHA, "input_seals": seals, "runner_sha256": fingerprint(Path(__file__))})
    write(output / "seal.json", {"prediction_sha256": fingerprint(output / "predictions.json"),
          "plan_sha256": fingerprint(output / "plan.json")})


def score(source, directory):
    from openpyxl import load_workbook

    plan, table, seal = sealed(directory)
    if (fingerprint(source) != SOURCE_SHA or plan["source_sha256"] != SOURCE_SHA
            or plan["runner_sha256"] not in {LEGACY_RUNNER, fingerprint(Path(__file__))}):
        raise ValueError("source or scoring program differs")
    evaluations = {row[0]: row for row in table}
    keys = ["baseline", *(s["prediction_sha256"] for s in plan["input_seals"])]
    scores = {key: counts() for key in [*keys, "combined"]}
    changes = {key: {"additional_detections": 0, "lost_detections": 0, "cleared_false_positives": 0,
                     "new_false_positives": 0} for key in keys}
    book = load_workbook(source, read_only=True, data_only=True, keep_links=False)
    try:
        sheet, = book.worksheets
        rows = sheet.iter_rows(min_col=26, max_col=26, values_only=True)
        if next(rows) != ("label",):
            raise ValueError("publisher label column differs")
        for ordinal, (label,) in enumerate(rows, 1):
            if ordinal not in evaluations:
                continue
            _, old, final, _, proposals = evaluations.pop(ordinal)
            if label not in LABELS:
                raise ValueError("unknown truth")
            threat = label != "normal"
            record(scores["combined"], threat, final)
            for key, previous in distinct_votes(keys, [old, *proposals]).items():
                record(scores[key], threat, previous)
                if (previous is threat) != (final is threat):
                    if threat:
                        name = "additional_detections" if final is True else "lost_detections"
                    else:
                        name = "cleared_false_positives" if final is False else "new_false_positives"
                    changes[key][name] += 1
    finally:
        book.close()
    if evaluations or fingerprint(source) != SOURCE_SHA or fingerprint(directory / "predictions.json") != seal["prediction_sha256"]:
        raise ValueError("missing or changed input")
    write(directory / "report.json", {"metrics": {k: metrics(v) for k, v in scores.items()},
          "changes_to_combined": changes, "seal": seal, "provider_calls": 0})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    cap = modes.add_parser("capture")
    cap.add_argument("baseline", type=Path)
    cap.add_argument("output", type=Path)
    cap.add_argument("inputs", type=Path, nargs="+")
    scoring = modes.add_parser("score")
    scoring.add_argument("source", type=Path)
    scoring.add_argument("output", type=Path)
    arguments = cli.parse_args()
    if arguments.mode == "capture":
        capture(arguments.baseline, arguments.inputs, arguments.output)
    else:
        score(arguments.source, arguments.output)
