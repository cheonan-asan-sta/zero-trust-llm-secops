"""Check the two fixed public web cohorts using unrounded confusion counts."""

import argparse
from math import isclose
from pathlib import Path

from scripts.evaluate_local_remote_holdout import fingerprint, read, write

POPULATIONS = {"wordpress": (15995, 11249), "ait_onion": (6398, 75534)}


def assess(counts, expected):
    values = [counts[k] for k in ("tp", "fp", "fn", "tn")]
    if any(type(x) is not int or x < 0 for x in values):
        raise ValueError("invalid confusion count")
    tp, fp, fn, tn = values
    positives, negatives = expected
    if tp + fn != positives or tn + fp != negatives or counts["population"] != sum(expected):
        raise ValueError("fixed population differs")
    ratios = {"precision": (tp, tp + fp), "recall": (tp, positives),
              "f1": (2 * tp, 2 * tp + fp + fn), "false_positive_rate": (fp, negatives)}
    flags = {}
    for name, (numerator, denominator) in ratios.items():
        reported = counts[name]
        if denominator == 0:
            if reported is not None:
                raise ValueError("undefined metric was reported")
            flags[name] = False
            continue
        if not isinstance(reported, (int, float)) or not isclose(reported, numerator / denominator, abs_tol=1e-12):
            raise ValueError(f"reported {name} disagrees with counts")
        flags[name] = (20 * numerator <= denominator if name == "false_positive_rate"
                       else 20 * numerator >= 19 * denominator)
    # If precision and recall both reach 95%, their harmonic mean also reaches 95%.
    add = max(0, (19 * positives + 19) // 20 - tp)
    def clear_needed(final_tp):
        return max(0, fp - min(negatives // 20, final_tp // 19))
    return {"counts": dict(zip(("tp", "fp", "fn", "tn"), values, strict=True)), "population": sum(expected),
            "targets": flags, "all_targets": all(flags.values()),
            "minimum_new_detections_for_recall": add,
            "false_positives_to_clear_at_minimum_new_detections": clear_needed(tp + add),
            "minimum_false_positives_to_clear_even_if_all_threats_found": clear_needed(positives)}


def safe(changes, lost):
    values = (changes[lost], changes["new_false_positives"])
    if any(type(v) is not int or v < 0 for v in values):
        raise ValueError("invalid row-change counts")
    return all(v == 0 for v in values)


def check(wordpress, ait, *, anchor="baseline"):
    wp, onion = read(wordpress), read(ait)
    if wp.get("provider_calls") != 0 or onion.get("provider_calls") != 0:
        raise ValueError("expected reports from local measurements")
    a = assess(wp["metrics"]["combined"], POPULATIONS["wordpress"])
    a["no_regression"] = all(safe(wp["changes_to_combined"][k], "lost_detections") for k in {"baseline", anchor})
    ait_scopes = onion["results"]
    b = assess(ait_scopes["publisher_agreement_only"]["candidate"], POPULATIONS["ait_onion"])
    b["no_regression"] = all(safe(ait_scopes[k], "lost_existing_detections")
                             for k in ("publisher_agreement_only", "publisher_time", "publisher_similarity"))
    return {"wordpress": a, "ait_onion": b, "both_pass": all(c["all_targets"] and c["no_regression"] for c in (a, b)),
            "wordpress_report_sha256": fingerprint(wordpress), "ait_report_sha256": fingerprint(ait),
            "wordpress_comparison_anchor": anchor}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("wordpress", type=Path)
    p.add_argument("ait", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--wp-anchor", default="baseline")
    args = p.parse_args()
    write(args.output, check(args.wordpress, args.ait, anchor=args.wp_anchor))
