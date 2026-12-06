"""Compare the fixed WordPress review rule against a sealed AIT access-log cohort."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_wp_public_review import (
    add_count,
    combine,
    development_index,
    model_probabilities,
    preserve_alert,
    read_scope,
    request_features,
    without_size,
)
from scripts.f1_lab.native_bayes import counts, metrics


def compare(args):
    from threadpoolctl import threadpool_limits

    training = combine(read(args.capture)["cohorts"]["development"])
    compact = development_index(training, without_size)
    comparable = development_index(training, read_scope)
    confirmed = {
        key
        for key, bucket in compact.items()
        if key[0] == 2 and bucket[True] >= 2 and bucket[False] == 0
    }
    seal = read(args.catalog / "seal.json")
    source = seal["source"]
    forecasts = args.catalog / "decisions.bin"
    reference = read(args.catalog / "report.json")
    if (
        fingerprint(args.observations) != source["member_sha256"]
        or fingerprint(forecasts) != seal["decisions_sha256"]
        or fingerprint(args.archive) != source["archive_sha256"]
    ):
        raise ValueError("AIT inputs differ from their sealed checksums")
    raw_predictions = forecasts.read_bytes()
    if len(raw_predictions) != 3 * seal["rows"] or set(raw_predictions) - {0, 1, 2}:
        raise ValueError("invalid AIT prediction stream")
    host = source["member"].split("/")[-1].split("-access.log")[0]
    with args.observations.open("rb") as stream:
        observed = [
            request_features(row.decode("utf-8", errors="replace").rstrip("\r\n"), code, 0, host)
            for row, code in zip(stream, raw_predictions[2::3], strict=True)
        ]
    with threadpool_limits(limits=2):
        probabilities = model_probabilities(training, [(key, 0, 0) for key in observed])
    predictions = [
        preserve_alert(
            (None, False, True)[key[0]],
            probability,
            without_size(key) in confirmed,
            comparable.get(read_scope(key), {}).get(False, 0),
            key[1],
        )
        for key, probability in zip(observed, probabilities, strict=True)
    ]

    truth_member = source["member"].replace("gather/", "labels/", 1)
    with ZipFile(args.archive) as package:
        payload = package.read(truth_member)
    if hashlib.sha256(payload).hexdigest() != reference["labels_sha256"]:
        raise ValueError("AIT annotation checksum differs")
    line_numbers = [json.loads(line)["line"] for line in payload.splitlines()]
    positives = set(line_numbers)
    if len(positives) != len(line_numbers) or any(
        type(n) is not int or not 1 <= n <= len(observed) for n in positives
    ):
        raise ValueError("AIT annotations do not match physical log ordinals")
    before, after = counts(), counts()
    transitions = {"lost_prior_detections": 0, "removed_unmatched_alerts": 0}
    for ordinal, (key, revised) in enumerate(zip(observed, predictions, strict=True), 1):
        truth = ordinal in positives
        prior = (None, False, True)[key[0]]
        if prior is True and revised is False:
            transitions["lost_prior_detections" if truth else "removed_unmatched_alerts"] += 1
        add_count(before, truth, prior, 1)
        add_count(after, truth, revised, 1)
    if metrics(before) != reference["stages"]["final_exchange"]:
        raise ValueError("replayed upstream comparison differs from the sealed result")
    write(
        args.output,
        {
            "cohort": seal["role"],
            "before": metrics(before),
            "after": metrics(after),
            "transitions": transitions,
            "observations_sha256": source["member_sha256"],
            "labels_sha256": reference["labels_sha256"],
            "decisions_sha256": seal["decisions_sha256"],
            "scope": "out-of-domain stress test; no AIT examples enter training; Organization Y history flags unavailable",
            "capture_sha256": fingerprint(args.capture),
            "runner_sha256": fingerprint(Path(__file__)),
            "paid_api_calls": 0,
            "historical_requests_replayed": 0,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("capture", "observations", "catalog", "archive", "output"):
        parser.add_argument(item, type=Path)
    compare(parser.parse_args())


if __name__ == "__main__":
    main()
