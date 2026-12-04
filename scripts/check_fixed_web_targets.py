"""Check the two fixed public web cohorts using unrounded confusion counts."""

import argparse
from math import isclose
from pathlib import Path

from scripts.evaluate_local_remote_holdout import fingerprint, read, write

POPULATIONS = {"wordpress": (15995, 11249), "ait_onion": (6398, 75534)}
AIT_VIEWS = {
    "publisher_agreement_only": POPULATIONS["ait_onion"],
    "publisher_time": (6429, 75534),
    "publisher_similarity": (6398, 75565),
}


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


def consistent_delta(before, after, *, gained, lost, cleared, added):
    deltas = (gained, lost, cleared, added)
    if any(type(n) is not int or n < 0 for n in deltas):
        raise ValueError("invalid row-change counts")
    if (after["tp"] - before["tp"] != gained - lost
            or after["fp"] - before["fp"] != added - cleared):
        raise ValueError("row changes disagree with confusion counts")


def ait_view(view, expected):
    before, after = view["before"], view["candidate"]
    assess(before, expected)
    result = assess(after, expected)
    changes = safe(view, "lost_existing_detections")
    if changes and after["tp"] < before["tp"]:
        raise ValueError("claimed lossless AIT result lost true positives")
    gained = after["tp"] - before["tp"] + view["lost_existing_detections"]
    consistent_delta(before, after, gained=gained, lost=view["lost_existing_detections"],
                     cleared=view["removed_false_positives"], added=view["new_false_positives"])
    for counts in (before, after):
        errors = counts["inference_errors"]
        if type(errors) is not int or not 0 <= errors <= counts["fp"] + counts["fn"]:
            raise ValueError("invalid inference error count")
    result["no_regression"] = changes and after["inference_errors"] <= before["inference_errors"]
    return result


def check(wordpress, ait, *, anchor="baseline"):
    wp, onion = read(wordpress), read(ait)
    if wp.get("provider_calls") != 0 or onion.get("provider_calls") != 0:
        raise ValueError("expected reports from local measurements")
    after = wp["metrics"]["combined"]
    a = assess(after, POPULATIONS["wordpress"])
    checks = []
    for key in sorted({"baseline", anchor}):
        before = wp["metrics"][key]
        assess(before, POPULATIONS["wordpress"])
        d = wp["changes_to_combined"][key]
        consistent_delta(before, after, gained=d["additional_detections"], lost=d["lost_detections"],
                         cleared=d["cleared_false_positives"], added=d["new_false_positives"])
        checks.append(safe(d, "lost_detections"))
    a["no_regression"] = all(checks)
    views = {name: ait_view(onion["results"][name], expected) for name, expected in AIT_VIEWS.items()}
    b = views["publisher_agreement_only"].copy()
    b["no_regression"] = all(v["no_regression"] for v in views.values())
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
