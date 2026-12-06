"""Bound what the observed WordPress log features can prove on the fixed public split."""

import argparse
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_get_navigation import previous_predictions
from scripts.evaluate_wp_login_and_residual import CANDIDATES, FORM_VISIT, LOGIN, LOGIN_PATH
from scripts.evaluate_wp_php_get_history import CONTROL, PREVIOUS
from scripts.evaluate_wp_public_read_history import FOOTER, guarded, inputs, same_origin
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST
from scripts.f1_lab.raw_semantics import semantic_observations

COVERAGE_BITS = sum(CANDIDATES) | FORM_VISIT | LOGIN
SHAPE_FIELDS = (
    "http_semantic_parse_error", "http_percent_layers", "http_query_parameters",
    "http_query_duplicate_keys", "http_query_size", "http_path_depth",
    "http_path_extension", "http_user_agent_kind",
)


def projection(line, prediction, flags, host):
    hit = REQUEST.search(line)
    if not hit:
        return prediction, "unparsed", "", "", False, False, -1, flags & COVERAGE_BITS
    method, target, status = hit.groups()
    path, has_query, _ = target.partition("?")
    kind = "login" if LOGIN_PATH.fullmatch(path) else "controlled" if CONTROL.search(path) else "ordinary"
    if kind == "ordinary" and path.endswith(".php"):
        kind = "php"
    footer = FOOTER.match(line, hit.end())
    length = footer[1] if footer else ""
    length_bucket = min(20, int(length).bit_length()) if length.isdecimal() else -1
    return (
        prediction, method, status, kind, bool(has_query), bool(footer and same_origin(footer[2], host)),
        length_bucket, flags & COVERAGE_BITS,
    )


def collect(args):
    base, split = inputs(args)
    prior_seal = args.previous / "seal.json"
    flag_seal = args.flags / "seal.json"
    prior, flag_spec = read(prior_seal), read(flag_seal)
    if fingerprint(prior_seal) != PREVIOUS or read(args.previous / "choice.json")["selected"] != [2]:
        raise ValueError("previous patch differs")
    if flag_spec["prior"] != PREVIOUS or flag_spec["split"] != fingerprint(args.split) or flag_spec["label_reads"]:
        raise ValueError("history evidence was not sealed on this split")
    result = {phase: {"request_and_history": {}, "extended_request_shape": {}}
              for phase in ("development", "holdout")}
    clear_hosts = {}
    with ZipFile(args.source) as archive:
        rules = [tuple(item["filter"]) for item in yaml.safe_load(archive.read(LABEL_MEMBER))]
        for index, member in enumerate(base["members"]):
            site = member["site"]
            phase = next(key for key in result if site in split[key])
            host = member["member"].split("/")[3].casefold()
            rows, predictions = previous_predictions(
                args, member, {"archive": archive, "entry": prior["members"][index]}
            )
            flag_file = args.flags / f"flags-{index:02}.bin"
            if fingerprint(flag_file) != flag_spec["files"][str(index)]:
                raise ValueError("history features differ")
            coarse = result[phase]["request_and_history"]
            extended = result[phase]["extended_request_shape"]
            for row, predicted, flags in zip(rows, predictions, flag_file.read_bytes(), strict=True):
                if predicted == 3:
                    continue
                key = projection(row, predicted, flags, host)
                truth = any(all(value in row for value in rule) for rule in rules)
                coarse.setdefault(key, Counter())[truth] += 1
                observed = semantic_observations(row)
                shape = tuple(observed[field] for field in SHAPE_FIELDS)
                clearable = (
                    key[0] == 2 and key[1] in {"GET", "HEAD"} and key[2].startswith("2")
                    and key[3] == "ordinary" and not key[4] and key[5] and not guarded(row)
                )
                expanded_key = key + shape + (clearable,)
                extended.setdefault(expanded_key, Counter())[truth] += 1
                if clearable and phase == "development":
                    clear_hosts.setdefault(expanded_key, set()).add(site)
    return result, clear_hosts


def max_detected(buckets, budget):
    """Optimistic upper bound from an answer-aware selection of whole groups."""
    free = 0
    choices = []
    for bucket in buckets.values():
        attempts, background = bucket[True], bucket[False]
        if not background:
            free += attempts
        elif attempts and background <= budget:
            choices.append((attempts, background))
    best = [free] * (budget + 1)
    for attempts, background in choices:
        for capacity in range(budget, background - 1, -1):
            best[capacity] = max(best[capacity], best[capacity - background] + attempts)
    return best[-1]


def replay(buckets, permitted, clear=()):
    baseline, candidate = counts(), counts()
    gained, new_false, lost, cleared, listed_groups = 0, 0, 0, 0, 0
    for key, bucket in buckets.items():
        prior = (None, False, True)[key[0]]
        added = key in permitted
        removed = key in clear
        listed_groups += added
        for truth, number in bucket.items():
            before, after = counts(), counts()
            record(before, truth, prior)
            record(after, truth, True if added else False if removed else prior)
            for field in baseline:
                baseline[field] += before[field] * number
                candidate[field] += after[field] * number
        if added:
            gained += bucket[True]
            new_false += bucket[False]
        if removed:
            lost += bucket[True]
            cleared += bucket[False]
    removed_diagnostics = {"removed_unmatched_alerts": cleared, "lost_detections": lost}
    return metrics(baseline), metrics(candidate), {
        "extra_threats_found": gained, "new_false_positives": new_false,
        "lost_detections": lost, "applicable_development_groups": listed_groups,
    }, removed_diagnostics


def selected_without_background(buckets, eligible=(1,)):
    return {key for key, bucket in buckets.items() if key[0] in eligible and bucket[True] >= 5 and bucket[False] == 0}


def backoff_predictions(development, target, omitted, *, eligible=(1,)):
    def reduced(key):
        return tuple(value for index, value in enumerate(key) if index not in omitted)

    pooled = {}
    for key, counts_for_key in development.items():
        pooled.setdefault(reduced(key), Counter()).update(counts_for_key)
    approved = selected_without_background(pooled, eligible)
    return {key for key in target if reduced(key) in approved}


def evaluate(groups, reference, clear_hosts, *, backoff):
    development = groups["development"]
    permitted = selected_without_background(development)
    clear = {key for key, bucket in groups["development"].items()
             if len(clear_hosts.get(key, ())) >= 2 and bucket[False] >= 50 and bucket[True] == 0}
    report = {"development_groups_selected": len(permitted), "development_clearance_groups": len(clear)}
    for phase, buckets in groups.items():
        frozen, alternative, changes, _ = replay(buckets, permitted)
        _, with_clearance, _, clearance_changes = replay(buckets, permitted, clear)
        if frozen != reference[phase]["after"]:
            raise ValueError(f"{phase} reference confusion matrix differs")
        positives = frozen["tp"] + frozen["fn"]
        negatives = frozen["tn"] + frozen["fp"]
        budget = min(positives // 19, negatives // 20)
        mixed = [group for group in buckets.values() if group[True] and group[False]]
        best = max_detected(buckets, budget)
        minimum_fp_to_preserve = sum(
            bucket[False] for key, bucket in buckets.items() if key[0] == 2 and bucket[True]
        )
        report[phase] = {
            "baseline": frozen,
            "alternative": alternative,
            "changes": changes,
            "alternative_targets": thresholds(alternative),
            "with_clearance": with_clearance,
            "clearance_changes": clearance_changes,
            "groups": len(buckets),
            "mixed_groups": len(mixed),
            "positive_rows_in_mixed_groups": sum(group[True] for group in mixed),
            "max_fp_budget_even_with_perfect_recall": budget,
            "optimistic_bound_tp": best,
            "optimistic_bound_recall": best / positives,
            "minimum_fp_if_all_existing_detections_retained_by_group": minimum_fp_to_preserve,
            "minimum_tp_for_95_percent": (19 * positives + 19) // 20,
        }
        if backoff:
            size_index = 6
            agent_index = 8 + SHAPE_FIELDS.index("http_user_agent_kind")
            axes = {"response_size": {size_index}, "browser_kind": {agent_index},
                    "response_size_and_browser_kind": {size_index, agent_index}}
            alternatives = {}
            for label, omitted in axes.items():
                extra = backoff_predictions(development, buckets, omitted) - permitted
                _, result, delta, _ = replay(buckets, permitted | extra)
                alternatives[label] = {
                    "metrics": result,
                    "targets": thresholds(result),
                    "additional_detections_vs_extended": delta["extra_threats_found"] - changes["extra_threats_found"],
                    "additional_unmatched_alerts_vs_extended": delta["new_false_positives"] - changes["new_false_positives"],
                    "lost_existing_detections": delta["lost_detections"],
                }
            report[phase]["backoff_trials"] = alternatives
            priority = selected_without_background(development, (1, 2)) | backoff_predictions(
                development, buckets, {size_index}, eligible=(1, 2),
            )
            priority_true = sum(bucket[True] for key, bucket in buckets.items() if key in priority)
            priority_false = sum(bucket[False] for key, bucket in buckets.items() if key in priority)
            priority_result = metrics({
                "tp": priority_true, "fp": priority_false, "fn": positives - priority_true,
                "tn": negatives - priority_false, "inference_errors": 0,
            })
            report[phase]["review_priority"] = {
                "metrics": priority_result,
                "targets": thresholds(priority_result),
                "existing_detected_threats_outside_priority": sum(
                    bucket[True] for key, bucket in buckets.items() if key[0] == 2 and key not in priority
                ),
            }
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "baseline", "split", "previous", "flags", "expected", "output"):
        cli.add_argument(field, type=Path)
    args = cli.parse_args()
    groups, clear_hosts = collect(args)
    reference = read(args.expected)
    report = {
        "paid_api_calls": 0,
        "http_requests_replayed": 0,
        "was_deployed": False,
        "rule": "promote prior negative only with five publisher positives and zero unmatched development rows",
        "clearance_trial": "read-only ordinary successful request, same-origin referrer, no intrinsic alert, at least fifty unmatched rows across two development hosts and no publisher positives",
        "source_sha256": fingerprint(args.source),
        "split_sha256": fingerprint(args.split),
        "flag_seal_sha256": fingerprint(args.flags / "seal.json"),
        "runner_sha256": fingerprint(Path(__file__)),
        "projections": {
            name: evaluate(
                {phase: shapes[name] for phase, shapes in groups.items()}, reference,
                clear_hosts if name == "extended_request_shape" else {},
                backoff=name == "extended_request_shape",
            )
            for name in groups["development"]
        },
    }
    write(args.output, report)


if __name__ == "__main__":
    main()
