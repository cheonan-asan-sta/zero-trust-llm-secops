"""Count distinct request groups behind changes in a sealed WordPress comparison."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path

from scripts.compare_wp_temporal_corrections import LABELS, SOURCE_SHA, sealed
from scripts.evaluate_local_remote_holdout import fingerprint, write


def summarize(buckets):
    n = len(buckets)
    residual = {}
    for name in ("fp", "fn", "additional_detections", "cleared_false_positives", "new_false_positives", "lost_detections"):
        sizes = sorted((g[name] for g in buckets.values() if g[name]), reverse=True)
        residual[name] = {"rows": sum(sizes), "different_request_groups": len(sizes),
                          "largest_group_rows": sizes[0] if sizes else 0, "top_five_groups_rows": sum(sizes[:5])}
    return {"different_request_groups": n, "mixed_publisher_label_groups": sum(
            bool(g["normal"] and g["threat"]) for g in buckets.values()), "counts": residual}


def comparison(source, directory, output):
    from openpyxl import load_workbook

    plan, rows, seal = sealed(directory)
    if fingerprint(source) != SOURCE_SHA or plan["source_sha256"] != SOURCE_SHA:
        raise ValueError("unexpected source")
    by_id = {r[0]: r for r in rows}
    if len(by_id) != 27244 or len(rows) != len(by_id):
        raise ValueError("unexpected comparison population")
    groups = defaultdict(Counter)
    categories = defaultdict(Counter)
    book = load_workbook(source, read_only=True, data_only=True, keep_links=False)
    try:
        sheet, = book.worksheets
        stream = sheet.iter_rows(min_col=26, max_col=26, values_only=True)
        if next(stream) != ("label",):
            raise ValueError("unexpected truth column")
        for i, (label,) in enumerate(stream, 1):
            if i not in by_id:
                continue
            _, baseline, current, group, _ = by_id.pop(i)
            if label not in LABELS:
                raise ValueError("unexpected class")
            truth = label != "normal"
            g = groups[group]
            name = ("tp" if current is True else "fn") if truth else ("tn" if current is False else "fp")
            g[name] += 1
            g["threat" if truth else "normal"] += 1
            categories[label][name] += 1
            if (current is truth) != (baseline is truth):
                change = (("additional_detections" if truth else "cleared_false_positives") if current is truth
                          else ("lost_detections" if truth else "new_false_positives"))
                g[change] += 1
                categories[label][change] += 1
    finally:
        book.close()
    if by_id or fingerprint(source) != SOURCE_SHA or fingerprint(directory / "predictions.json") != seal["prediction_sha256"]:
        raise ValueError("incomplete or changed sources")
    write(output, {"fixed_population": len(rows), "group_definition": "method, request target, HTTP version and body",
          "rows_and_groups": summarize(groups), "published_classes": categories, "provider_calls": 0,
          "source_sha256": SOURCE_SHA, "prediction_sha256": seal["prediction_sha256"]})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "directory", "output"):
        p.add_argument(field, type=Path)
    a = p.parse_args()
    comparison(a.source, a.directory, a.output)
