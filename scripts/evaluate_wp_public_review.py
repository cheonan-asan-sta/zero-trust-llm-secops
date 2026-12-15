"""Verify a WordPress alert refinement on the fixed public evaluation hosts."""

import argparse
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

import yaml

from scripts.audit_wp_public_evidence_capacity import (
    SHAPE_FIELDS,
    projection,
    selected_without_background,
)
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_get_navigation import previous_predictions
from scripts.evaluate_wp_php_get_history import PREVIOUS
from scripts.evaluate_wp_public_read_history import inputs
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics
from scripts.f1_lab.raw_observations import REQUEST
from scripts.f1_lab.raw_semantics import semantic_observations

EVIDENCE_FIELDS = (
    "http_encoding_replacement",
    "http_sql_terms",
    "http_sql_boolean_comparison",
    "http_sql_comment",
    "http_shell_separator",
    "http_template_syntax",
    "http_query_base64_shape",
)
WP_ENDPOINTS = {
    "wp-login.php": "login",
    "wp-cron.php": "cron",
    "xmlrpc.php": "xmlrpc",
    "admin-ajax.php": "admin_ajax",
    "wp-comments-post.php": "comment",
    "wp-json": "rest",
    "index.php": "index",
}


def endpoint_family(row):
    candidate = REQUEST.search(row)
    if not candidate:
        return "unparsed"
    path = candidate[2].partition("?")[0].split("/")
    for name in ("wp-admin", "wp-includes", "wp-content", "wp-json"):
        if name in path:
            return WP_ENDPOINTS.get(path[-1], name)
    return WP_ENDPOINTS.get(path[-1], "other")


def request_features(row, predicted, flags, host):
    key = projection(row, predicted, flags, host)
    observed = semantic_observations(row)
    shape = tuple(observed[field] for field in SHAPE_FIELDS)
    evidence = tuple(observed[field] for field in EVIDENCE_FIELDS)
    # Keep generic request shape and rounded response size. Omit raw identities and values.
    return (*key[:6], key[7], *shape, endpoint_family(row), *evidence, key[6])


def setup_inputs(args):
    base, split = inputs(args)
    prior_file = args.previous / "seal.json"
    flag_file = args.flags / "seal.json"
    prior, history = read(prior_file), read(flag_file)
    if (
        fingerprint(prior_file) != PREVIOUS
        or read(args.previous / "choice.json")["selected"] != [2]
        or history["prior"] != PREVIOUS
        or history["split"] != fingerprint(args.split)
        or history["label_reads"] != 0
    ):
        raise ValueError("unexpected evaluation seals")
    return base, split, prior, history


def collect(args):
    base, split, prior, history = setup_inputs(args)
    result = {host: {} for partition in ("development", "holdout") for host in split[partition]}
    with ZipFile(args.source) as archive:
        rules = [tuple(item["filter"]) for item in yaml.safe_load(archive.read(LABEL_MEMBER))]
        for index, member in enumerate(base["members"]):
            host = member["member"].split("/")[3].casefold()
            rows, predictions = previous_predictions(
                args, member, {"archive": archive, "entry": prior["members"][index]}
            )
            flag_file = args.flags / f"flags-{index:02}.bin"
            if fingerprint(flag_file) != history["files"][str(index)]:
                raise ValueError("history features differ")
            buckets = result[member["site"]]
            for row, predicted, flags in zip(
                rows, predictions, flag_file.read_bytes(), strict=True
            ):
                if predicted == 3:
                    continue
                vector = request_features(row, predicted, flags, host)
                truth = any(all(value in row for value in rule) for rule in rules)
                buckets.setdefault(vector, Counter())[truth] += 1
    write(
        args.output,
        {
            "source_sha256": fingerprint(args.source),
            "split_sha256": fingerprint(args.split),
            "feature_set": "public_request_structure_and_security_evidence_v2",
            "cohorts": {
                phase: [
                    [
                        [key, bucket[True], bucket[False]]
                        for key, bucket in sorted(result[host].items())
                    ]
                    for host in split[phase]
                ]
                for phase in ("development", "holdout")
            },
        },
    )


def combine(partitions):
    groups = {}
    for cohort in partitions:
        for features, positive, negative in cohort:
            counts_for_features = groups.setdefault(tuple(features), Counter())
            counts_for_features.update({True: positive, False: negative})
    return [(key, group[True], group[False]) for key, group in sorted(groups.items())]


def exact_shape(key):
    return (*key[:6], key[-1], key[6], *key[7:15], False)


def without_size(key):
    return (*key[:15], False)


def development_index(rows, key_for):
    groups = {}
    for features, positive, negative in rows:
        groups.setdefault(key_for(features), Counter()).update({True: positive, False: negative})
    return groups


def read_scope(features):
    return features[1], features[15], features[13], features[4]


def preserve_alert(prior, probability, previous_positive_shape, development_background, method):
    """Keep uncertain classifications and guard reads with sparse development evidence."""
    if prior is not True:
        return prior
    insufficient_read_evidence = method in {"GET", "HEAD"} and development_background == 0
    return bool(probability >= 0.5 or previous_positive_shape or insufficient_read_evidence)


def model_probabilities(training, evaluation):
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.feature_extraction import DictVectorizer

    def dictionaries(rows):
        return [{str(index): str(value) for index, value in enumerate(row[0])} for row in rows]

    vectorizer = DictVectorizer(sparse=False)
    features = vectorizer.fit_transform(dictionaries(training))
    positive_total = sum(row[1] for row in training)
    negative_total = sum(row[2] for row in training)
    if not positive_total or not negative_total:
        raise ValueError("training requires both publisher classes")
    indices, truth, weights = [], [], []
    for index, (_, positive, negative) in enumerate(training):
        for label, amount, total in (
            (True, positive, positive_total),
            (False, negative, negative_total),
        ):
            if amount:
                indices.append(index)
                truth.append(label)
                weights.append(amount * (negative_total / total))
    model = HistGradientBoostingClassifier(max_leaf_nodes=15, min_samples_leaf=6, random_state=0)
    model.fit(features[np.array(indices)], truth, sample_weight=weights)
    return model.predict_proba(vectorizer.transform(dictionaries(evaluation)))[:, 1]


def add_count(matrix, truth, predicted, amount):
    if not amount:
        return
    if predicted is None:
        matrix["inference_errors"] += amount
        matrix["fn" if truth else "fp"] += amount
    else:
        outcome = ("t" if predicted == truth else "f") + ("p" if predicted else "n")
        matrix[outcome] += amount


def score(training, evaluation):
    nominal = development_index(training, exact_shape)
    reduced = development_index(training, without_size)
    comparable = development_index(training, read_scope)
    exact = selected_without_background(nominal)
    backoff = selected_without_background(reduced)
    confirmed = {
        key
        for key, group in reduced.items()
        if key[0] == 2 and group[True] >= 2 and group[False] == 0
    }
    before, after = counts(), counts()
    cleared, lost, introduced = 0, 0, 0
    for (key, positives, negatives), probability in zip(
        evaluation, model_probabilities(training, evaluation), strict=True
    ):
        prior = (
            None
            if key[0] == 0
            else key[0] == 2 or exact_shape(key) in exact or without_size(key) in backoff
        )
        revised = preserve_alert(
            prior,
            probability,
            without_size(key) in confirmed,
            comparable.get(read_scope(key), {}).get(False, 0),
            key[1],
        )
        if prior is True and revised is False:
            lost += positives
            cleared += negatives
        if prior is not True and revised is True:
            introduced += negatives
        for label, amount in ((True, positives), (False, negatives)):
            add_count(before, label, prior, amount)
            add_count(after, label, revised, amount)
    return (
        metrics(before),
        metrics(after),
        {
            "lost_existing_detections": lost,
            "removed_publisher_unmatched_alerts": cleared,
            "new_false_positives": introduced,
        },
    )


def evaluate(args):
    from sklearn import __version__ as sklearn_version
    from threadpoolctl import threadpool_limits

    source = read(args.capture)
    if source["feature_set"] != "public_request_structure_and_security_evidence_v2":
        raise ValueError("unexpected feature schema")
    training = source["cohorts"]["development"]
    evaluation = source["cohorts"]["holdout"]
    expected = read(args.reference)["projections"]["extended_request_shape"]["holdout"]
    with threadpool_limits(limits=2):
        before, after, changes = score(combine(training), combine(evaluation))
        folds = []
        for i, cohort in enumerate(training):
            source_rows = combine(fold for j, fold in enumerate(training) if j != i)
            d_before, d_after, d_changes = score(source_rows, combine([cohort]))
            folds.append({"before": d_before, "after": d_after, "changes": d_changes})
    if before != expected["backoff_trials"]["response_size"]["metrics"]:
        raise ValueError("recreated incumbent does not match the previous fixed evaluation")
    if after["tp"] - before["tp"] != -changes["lost_existing_detections"]:
        raise ValueError("triage must not add a new alert")
    write(
        args.output,
        {
            "before": before,
            "after": after,
            "changes": changes,
            "targets": thresholds(after),
            "development_leave_one_host_out": folds,
            "capture_sha256": fingerprint(args.capture),
            "prior_report_sha256": fingerprint(args.reference),
            "source_sha256": source["source_sha256"],
            "split_sha256": source["split_sha256"],
            "evaluator_sha256": fingerprint(Path(__file__)),
            "scikit_learn": sklearn_version,
            "reused_evaluation_hosts": True,
            "guard_adjusted_after_error_analysis": True,
            "scope": "offline publisher-label comparison; preserve uncertain cases for review",
            "paid_api_calls": 0,
            "historical_requests_replayed": 0,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    stages = parser.add_subparsers(dest="command", required=True)
    capture = stages.add_parser("capture")
    for item in ("source", "baseline", "split", "previous", "flags", "output"):
        capture.add_argument(item, type=Path)
    score_command = stages.add_parser("score")
    for item in ("capture", "reference", "output"):
        score_command.add_argument(item, type=Path)
    args = parser.parse_args()
    if args.command == "capture":
        collect(args)
    else:
        evaluate(args)


if __name__ == "__main__":
    main()
