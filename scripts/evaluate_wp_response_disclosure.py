"""Apply and rescore passive response evidence against a fixed WordPress evaluation."""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
from pathlib import Path

from scripts.check_fixed_web_targets import POPULATIONS, assess
from scripts.compare_wp_temporal_corrections import LABELS, PARTITION_SHA, SOURCE_SHA
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.web_response_disclosure import inspection_fields

BASELINE = "c650199c46fdc1354473ab3ff415b3b661bbeda0d2c41ec2d98c7bb0eec8c712"


@contextmanager
def workbook(source):
    from openpyxl import load_workbook

    book = load_workbook(source, read_only=True, data_only=True, keep_links=False)
    try:
        sheet, = book.worksheets
        yield sheet
    finally:
        book.close()


def publisher_digest(source):
    value = fingerprint(source)
    if value != SOURCE_SHA:
        raise ValueError("unexpected WordPress workbook")
    return value


def labels(source, ordinals):
    if not ordinals:
        return {}
    with workbook(source) as sheet:
        rows = sheet.iter_rows(min_col=26, max_col=26, values_only=True)
        if next(rows) != ("label",):
            raise ValueError("unexpected label field")
        expected = {i: value for i, (value,) in enumerate(rows, 1) if i in ordinals}
    if expected.keys() != ordinals or not set(expected.values()) <= LABELS:
        raise ValueError("incomplete or unexpected labels")
    return expected


def measured(rows):
    confusion = {"baseline": counts(), "candidate": counts()}
    changes = dict.fromkeys(("lost_existing_detections", "new_false_positives",
                            "recovered_threats", "removed_false_positives"), 0)
    for label, before, after, _group in rows:
        threat = label != "normal"
        record(confusion["baseline"], threat, before)
        record(confusion["candidate"], threat, after)
        if threat:
            changes["lost_existing_detections"] += before is True and after is not True
            changes["recovered_threats"] += before is not True and after is True
        else:
            changes["new_false_positives"] += before is not True and after is True
            changes["removed_false_positives"] += before is not False and after is False
    grades = {name: metrics(view) for name, view in confusion.items()}
    return {"rows": grades, "transitions": changes, "goal": assess(grades["candidate"], POPULATIONS["wordpress"])}


def run(source, part, previous, destination):
    source_sha = publisher_digest(source)
    if fingerprint(part) != PARTITION_SHA:
        raise ValueError("unexpected WordPress temporal partition")
    partition = read(part)["partitions"]
    if fingerprint(previous) != BASELINE:
        raise ValueError("unexpected previous predictions")
    earlier = read(previous)
    if [row[0] for row in earlier] != partition["evaluation"] or len(earlier) != 27244:
        raise ValueError("unexpected evaluation membership")
    roles = {i: name for name, rows in partition.items() for i in rows}
    evidence = {}
    with workbook(source) as sheet:
        rows = sheet.iter_rows(max_col=25, values_only=True)
        header = next(rows)
        indexes = [header.index(k) for k in ("request_line_method", "request_line_url", "request_body",
                                            "response_status", "response_body")]
        for i, row in enumerate(rows, 1):
            if i in roles:
                marks = inspection_fields(tuple(row[c] for c in indexes))
                if marks:
                    evidence[i] = marks
    development = labels(source, {i for i in evidence if roles[i] != "evaluation"})
    counts = defaultdict(Counter)
    for i, truth in development.items():
        for mark in evidence[i]:
            counts[mark][roles[i] + ("/normal" if truth == "normal" else "/threat")] += 1
    candidate_marks = {
        "structured_system_accounts", "structured_private_config", "internal_filesystem_table",
        "runtime_configuration_table", "structured_private_file_listing",
        "structured_process_identity", "structured_php_module_text",
    }
    admitted = {mark for mark in candidate_marks
                if not any(key.endswith("/normal") and value for key, value in counts[mark].items())}
    changes = []
    diagnostics = []
    high_level = defaultdict(Counter)
    for i, _, before, group, *_ in earlier:
        marks = evidence.get(i, ())
        alert = not admitted.isdisjoint(marks)
        if marks:
            diagnostics.append([i, marks])
        after = True if alert else before
        changes.append([i, before, after, group])
        if before is not True:
            for mark in marks:
                high_level[mark]["undecided" if before is None else "no_alert"] += 1
    destination.mkdir(parents=True, exist_ok=True)
    write(destination/"plan.json", {"source_sha256": source_sha, "partitions_sha256": fingerprint(part),
          "baseline_sha256": BASELINE, "runner_sha256": fingerprint(Path(__file__)),
          "detector_sha256": fingerprint(Path(__file__).with_name("f1_lab") / "web_response_disclosure.py"),
          "development_evidence": dict(counts), "admitted_independent_specs": sorted(admitted),
          "review_reach": high_level, "target_labels_opened": False, "requests_replayed": 0, "provider_calls": 0})
    write(destination/"predictions.json", changes)
    write(destination/"diagnostics.json", diagnostics)
    write(destination/"seal.json", {kind: fingerprint(destination/(kind + ".json")) for kind in
                                     ("plan", "predictions", "diagnostics")})


def score(source, part, previous, destination, expected_seal):
    seal_file = destination/"seal.json"
    plan = read(destination/"plan.json")
    if (plan["source_sha256"] != publisher_digest(source) or plan["baseline_sha256"] != fingerprint(previous)
            or plan["partitions_sha256"] != fingerprint(part) or plan["runner_sha256"] != fingerprint(Path(__file__))
            or plan["detector_sha256"] != fingerprint(Path(__file__).with_name("f1_lab") / "web_response_disclosure.py")
            or fingerprint(seal_file) != expected_seal or any(
                fingerprint(destination/(name + ".json")) != checksum for name, checksum in read(seal_file).items())):
        raise ValueError("benchmark inputs or seal differ")
    ids = read(part)["partitions"]["evaluation"]
    forecasts = read(destination/"predictions.json")
    baseline = read(previous)
    if len(ids) != 27244 or [r[0] for r in forecasts] != ids or any(
        (i, before, group) != (j, old, g)
        for (i, before, _, group), (j, _, old, g, *_) in zip(forecasts, baseline, strict=True)):
        raise ValueError("benchmark decisions shifted")
    truth = labels(source, set(ids))
    old = {i: before for i, before, _, _ in forecasts}
    diagnostics = defaultdict(Counter)
    for i, marks in read(destination/"diagnostics.json"):
        for mark in marks:
            diagnostics[mark][("normal" if truth[i] == "normal" else "threat")
                              + ("/already_detected" if old[i] is True else "/review_remaining")] += 1
    result = measured((truth[i], before, after, group) for i, before, after, group in forecasts)
    write(destination/"result.json", {"score": result, "diagnostic_counts": diagnostics,
                                       "provider_calls": 0, "requests_replayed": 0})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    for action in ("run", "score"):
        command = commands.add_parser(action)
        for field in ("source", "part", "previous", "destination"):
            command.add_argument(field, type=Path)
        if action == "score":
            command.add_argument("expected_seal")
    args = vars(cli.parse_args())
    function = {"run": run, "score": score}[args.pop("action")]
    function(**args)
