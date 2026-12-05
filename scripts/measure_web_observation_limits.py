"""Measure retrospective best-case bounds for identical HTTP observations on frozen decisions."""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from scripts.compare_wp_temporal_corrections import LABELS, SOURCE_SHA, sealed
from scripts.evaluate_local_remote_holdout import fingerprint, write


def digest(values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()).digest()


def bounds(groups, positives, negatives):
    """Correct every separable error, while preserving every presently correct decision."""
    fixed_fp = fixed_fn = mixed = mixed_rows = 0
    unresolved = []
    for (_, prior), counts in groups.items():
        benign, threat = counts[False], counts[True]
        if not (benign and threat):
            continue
        mixed += 1
        mixed_rows += benign + threat
        if prior is True:
            fixed_fp += benign
        elif prior is False:
            fixed_fn += threat
        else:
            unresolved.append((benign, threat))
    # Unknown decisions count as errors for both classes. Keep every undominated pair
    # of attainable error counts instead of claiming incompatible best cases together.
    frontier = {fixed_fn: fixed_fp}
    for benign, threat in unresolved:
        expanded = {}
        for fn, fp in frontier.items():
            for new_fn, new_fp in ((fn, fp + benign), (fn + threat, fp)):
                expanded[new_fn] = min(expanded.get(new_fn, new_fp), new_fp)
        frontier = {}
        best = negatives + 1
        for fn, fp in sorted(expanded.items()):
            if fp < best:
                frontier[fn] = fp
                best = fp
    possible = any(20 * fn <= positives and 20 * fp <= negatives and 19 * fp <= positives - fn
                   for fn, fp in frontier.items())
    return {"observation_and_prior_cells": len(groups), "mixed_cells": mixed, "rows_in_mixed_cells": mixed_rows,
            "minimum_remaining_fp": min(frontier.values()), "minimum_remaining_fn": min(frontier),
            "jointly_possible_with_oracle": possible,
            "frontier_if_all_separable_cases_correct": [{"fn": n, "fp": p} for n, p in frontier.items()]}


def measure(source, baseline, output):
    from openpyxl import load_workbook

    plan, table, seal = sealed(baseline)
    if plan["source_sha256"] != SOURCE_SHA or fingerprint(source) != SOURCE_SHA:
        raise ValueError("wrong benchmark")
    prior = {i: decision for i, _, decision, *_ in table}
    if len(prior) != 27244 or len(table) != len(prior):
        raise ValueError("incomplete or repeated evaluation rows")
    groups = {name: defaultdict(Counter) for name in ("request", "request_status", "request_status_response", "response_status")}
    totals = Counter()
    book = load_workbook(source, read_only=True, data_only=True, keep_links=False)
    try:
        stream = book.worksheets[0].iter_rows(values_only=True)
        header = next(stream)
        cols = [header.index(name) for name in ("request_line_method", "request_line_url", "request_body", "response_status", "response_body", "label")]
        for ordinal, row in enumerate(stream, 1):
            if ordinal not in prior:
                continue
            decision = prior.pop(ordinal)
            method, target, body, status, reply, label = (row[i] for i in cols)
            if label not in LABELS:
                raise ValueError("unknown truth")
            truth = label != "normal"
            totals[truth] += 1
            request = digest((method, target, body)).hex()
            response = digest((status, reply)).hex()
            views = {"request": request, "request_status": (request, status),
                     "request_status_response": (request, response), "response_status": response}
            for name, key in views.items():
                groups[name][key, decision][truth] += 1
    finally:
        book.close()
    if prior or (totals[True], totals[False]) != (15995, 11249) or fingerprint(source) != SOURCE_SHA:
        raise ValueError("population changed")
    write(output, {"population": sum(totals.values()), "prediction_sha256": seal["prediction_sha256"],
                   "source_sha256": SOURCE_SHA, "provider_calls": 0,
                   "scope": "Retrospective oracle bound for stated fields plus prior only. No learned or deployed rule. No request values exported.",
                   "views": {key: bounds(value, totals[True], totals[False]) for key, value in groups.items()}})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "baseline", "output"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    measure(a.source, a.baseline, a.output)
