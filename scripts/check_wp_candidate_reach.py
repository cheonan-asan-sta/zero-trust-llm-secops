"""Count a paired candidate's incremental decisions without reopening the evaluation labels."""

import argparse
from collections import Counter
from pathlib import Path

from scripts.compare_wp_temporal_corrections import (
    PARTITION_SHA,
    PRIOR_SHA,
    SOURCE_SHA,
    overlay,
    sealed,
)
from scripts.evaluate_local_remote_holdout import fingerprint, read, write


def compare(prior, current, win, linux, output):
    _, baseline, anchor = sealed(prior)
    cur_plan, before, previous = sealed(current)
    plan, choices, left = sealed(win)
    other, replica, right = sealed(linux)
    if (anchor["prediction_sha256"] != PRIOR_SHA or fingerprint(prior / "partitions.json") != PARTITION_SHA
            or cur_plan["source_sha256"] != SOURCE_SHA or any(p["source_sha256"] != SOURCE_SHA for p in (plan, other))
            or any(p.get("partition_sha256", p.get("partitions_sha256")) != PARTITION_SHA for p in (plan, other, cur_plan))
            or any(p.get("prior_sha256", p.get("retained_prediction_sha256")) != PRIOR_SHA for p in (plan, other, cur_plan))):
        raise ValueError("source, population or baseline differs")
    if left["prediction_sha256"] != right["prediction_sha256"] or choices != replica:
        raise ValueError("platforms produced different predictions")
    indices = read(prior / "partitions.json")["partitions"]["evaluation"]
    if len(indices) != 27244 or len(set(indices)) != len(indices):
        raise ValueError("different temporal evaluation")
    moves, distinct = Counter(), set()
    for i, row, previous_row, candidate in zip(indices, baseline, before, choices, strict=True):
        if row[0] != i:
            raise ValueError("unexpected ordinal")
        result = overlay(row, (previous_row, candidate))
        if result[2] is not previous_row[2]:
            moves[str(previous_row[2]) + "_to_" + str(result[2])] += 1
            distinct.add(row[3])
    write(output, {"baseline_sha256": PRIOR_SHA, "current_sha256": previous["prediction_sha256"],
                   "windows_plan_sha256": left["plan_sha256"], "linux_plan_sha256": right["plan_sha256"],
                   "candidate_sha256": left["prediction_sha256"], "checked_rows": len(indices),
                   "changed_rows": sum(moves.values()), "changed_groups": len(distinct), "transitions": moves,
                   "final_labels_opened": False})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "current", "windows", "linux", "output"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    compare(a.baseline, a.current, a.windows, a.linux, a.output)
