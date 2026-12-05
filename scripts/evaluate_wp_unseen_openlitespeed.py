"""Score a frozen HTTP detector on unused WordPress hosts in the OpenLiteSpeed archive."""

import argparse
import hashlib
import re
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, git, read, write
from scripts.evaluate_public_apache_transfer import (
    THRESHOLD,
    forecast,
    frozen_model,
    observation_stream,
    records,
)
from scripts.evaluate_public_openlitespeed import (
    LABEL_MEMBER,
    SOURCE_SHA,
    SOURCE_URL,
    WINDOW_MEMBERS,
)
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST
from scripts.f1_lab.web_residual import WebResidualRefinement

ACCESS = re.compile(
    r"organization-y/log/home/([^/]+)/logs/[^/]+\.access_log(?:\.\d{4}_\d{2}_\d{2}(?:\.\d+)?)?"
)
CORE_ASSET = re.compile(r"/(?:[A-Za-z0-9_-]+/)?wp-includes/(?:css|js)/[A-Za-z0-9_./-]+\.(?:css|js)")
CONTENT_ASSET = re.compile(
    r"/(?:[A-Za-z0-9_-]+/)?wp-content/(?:plugins|themes)/[A-Za-z0-9_./-]+\.(?:css|js)"
)
MARKERS = {"core": CORE_ASSET, "content": CONTENT_ASSET}
DECISIONS = {None: 0, False: 1, True: 2}


def site_id(name):
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]


def roots_for(line):
    match = REQUEST.search(line)
    if match is None or match[1] != "GET" or match[3] not in {"200", "304"}:
        return ()
    try:
        route = urlsplit(match[2]).path
    except ValueError:
        return ()
    if {"..", "."} & set(route.split("/")):
        return ()
    return tuple(key for key, pattern in MARKERS.items() if pattern.fullmatch(route))


def verify_source(source):
    if fingerprint(source) != SOURCE_SHA:
        raise ValueError("unexpected publisher archive")


def prepare(source):
    with ZipFile(source) as archive:
        names = archive.namelist()
        earlier = {name for name in names if WINDOW_MEMBERS.fullmatch(name)}
        if len(earlier) != 32 or len(names) != len(set(names)):
            raise ValueError("unexpected development window or archive members")
        excluded_sites = {ACCESS.fullmatch(member)[1] for member in earlier}
        stats = {}
        for member in sorted(names):
            if (match := ACCESS.fullmatch(member)) is None or match[1] in excluded_sites:
                continue
            site = stats.setdefault(match[1], {"members": [], "observations": Counter()})
            rows, _ = records(archive, member)
            site["members"].append(member)
            site["observations"].update(marker for row in rows for marker in roots_for(row))
        selected = [
            member
            for name, site in sorted(stats.items())
            if all(site["observations"][key] for key in MARKERS)
            for member in site["members"]
        ]
        return selected, {
            site_id(name): {
                "members": len(site["members"]),
                "marker_counts": site["observations"],
                "verified_wordpress": all(site["observations"][key] for key in MARKERS),
            }
            for name, site in sorted(stats.items())
        }


def row_digest(line):
    return hashlib.blake2b(line.rstrip(b"\r\n"), digest_size=16).digest()


def prior_overlap(source, members):
    with ZipFile(source) as archive:
        previous = set()
        old_count = 0
        for name in sorted(n for n in archive.namelist() if WINDOW_MEMBERS.fullmatch(n)):
            with observation_stream(archive, name) as stream:
                for line in stream:
                    previous.add(row_digest(line))
                    old_count += 1
        if old_count != 1486913:
            raise ValueError("previous transfer population differs")
        overlap = {}
        for name in members:
            with observation_stream(archive, name) as stream:
                overlap[name] = {
                    index for index, line in enumerate(stream) if row_digest(line) in previous
                }
    return overlap, old_count


def predict(task):
    source, output, member, ordinal, excluded = task
    with ZipFile(source) as archive:
        rows, digest = records(archive, member)
    model, _ = frozen_model()
    residual = WebResidualRefinement(model)
    path = output / f"predictions-{ordinal:02}.bin"
    clean = [line for index, line in enumerate(rows) if index not in excluded]
    observed = iter(forecast(model, residual, clean, digest))
    with path.open("xb") as stream:
        stream.write(
            bytes(
                3 if index in excluded else DECISIONS[next(observed)["after"]]
                for index in range(len(rows))
            )
        )
    if path.stat().st_size != len(rows):
        raise ValueError("prediction row count differs from observations")
    return {
        "member": member,
        "site": site_id(ACCESS.fullmatch(member)[1]),
        "rows": len(rows),
        "observations_sha256": digest,
        "prior_exact_rows_excluded": len(excluded),
        "predictions": path.name,
        "predictions_sha256": fingerprint(path),
    }


def capture(source, output):
    verify_source(source)
    members, inventory = prepare(source)
    if not members:
        raise ValueError("no unused hosts with both WordPress markers")
    overlap, old_count = prior_overlap(source, members)
    _, pins = frozen_model()
    output.mkdir(parents=True, exist_ok=False)
    write(
        output / "plan.json",
        {
            "source": SOURCE_URL,
            "archive_sha256": SOURCE_SHA,
            "source_commit": git("rev-parse", "HEAD").decode().strip(),
            "runner_sha256": fingerprint(Path(__file__)),
            "model_pins": pins,
            "threshold": THRESHOLD,
            "selection": "All access members on a previously unused virtual host with both core and content asset markers.",
            "previous_window_members_excluded": 32,
            "previous_window_rows_compared": old_count,
            "prior_exact_rows_excluded": sum(map(len, overlap.values())),
            "eligibility_by_site": inventory,
            "members": members,
            "observations": "Access logs only, no request or response body, no server-verified session or redirect target.",
            "target_labels_opened": False,
            "provider_calls": 0,
            "requests_replayed": 0,
        },
    )
    with ProcessPoolExecutor(max_workers=3) as pool:
        receipts = list(
            pool.map(
                predict,
                ((source, output, name, i, overlap[name]) for i, name in enumerate(members, 1)),
            )
        )
    write(
        output / "seal.json",
        {"plan_sha256": fingerprint(output / "plan.json"), "members": receipts},
    )
    print(
        "Captured",
        sum(row["rows"] for row in receipts),
        "physical rows across",
        len(receipts),
        "members",
    )


def thresholds(result):
    if not result["tp"] + result["fn"]:
        return {
            key: (None if key != "false_positive_rate" else result[key] <= 0.05)
            for key in ("precision", "recall", "f1", "false_positive_rate")
        }
    return {
        key: (
            result[key] is not None
            and (result[key] <= 0.05 if key == "false_positive_rate" else result[key] >= 0.95)
        )
        for key in ("precision", "recall", "f1", "false_positive_rate")
    }


def score(source, output, sealed_sha):
    verify_source(source)
    seal_path = output / "seal.json"
    plan_path = output / "plan.json"
    plan, seal = read(plan_path), read(seal_path)
    if (
        fingerprint(seal_path) != sealed_sha
        or fingerprint(plan_path) != seal["plan_sha256"]
        or plan["archive_sha256"] != SOURCE_SHA
        or plan["runner_sha256"] != fingerprint(Path(__file__))
        or plan["target_labels_opened"]
        or plan["members"] != [row["member"] for row in seal["members"]]
    ):
        raise ValueError("evaluation seal differs")
    results = {policy: counts() for policy in ("publisher", "strict_only")}
    by_site = {}
    tally = Counter()
    with ZipFile(source) as archive:
        raw_rules = archive.read(LABEL_MEMBER)
        rules = yaml.safe_load(raw_rules)
        if not rules or not all(
            rule["sensitivity"] in {"moderate", "strict"}
            and rule["filter"]
            and all(isinstance(term, str) and term for term in rule["filter"])
            for rule in rules
        ):
            raise ValueError("unexpected publisher label rules")
        for member in seal["members"]:
            path = output / member["predictions"]
            decisions = path.read_bytes()
            rows, digest = records(archive, member["member"])
            if (
                fingerprint(path) != member["predictions_sha256"]
                or digest != member["observations_sha256"]
                or len(rows) != len(decisions)
                or len(rows) != member["rows"]
            ):
                raise ValueError("observations and prediction seal differ")
            site = by_site.setdefault(member["site"], counts())
            if decisions.count(3) != member["prior_exact_rows_excluded"]:
                raise ValueError("overlap exclusion count differs")
            for line, predicted in zip(rows, decisions, strict=True):
                if predicted == 3:
                    continue
                matched = {
                    rule["sensitivity"] for rule in rules if all(t in line for t in rule["filter"])
                }
                publisher, strict = bool(matched), "strict" in matched
                value = (None, False, True)[predicted]
                record(results["publisher"], publisher, value)
                record(results["strict_only"], strict, value)
                record(site, publisher, value)
                tally["publisher_positive"] += publisher
                tally["strict_positive"] += strict
    scored = {policy: metrics(values) for policy, values in results.items()}
    write(
        output / "report.json",
        {
            "source": SOURCE_URL,
            "archive_sha256": SOURCE_SHA,
            "seal_sha256": sealed_sha,
            "label_rules_sha256": hashlib.sha256(raw_rules).hexdigest(),
            "metrics": scored,
            "targets": {policy: thresholds(result) for policy, result in scored.items()},
            "by_site": {site: metrics(values) for site, values in by_site.items()},
            "label_coverage": dict(tally),
            "prior_exact_rows_excluded": plan["prior_exact_rows_excluded"],
            "provider_calls": 0,
            "requests_replayed": 0,
        },
    )
    print(scored)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="stage", required=True)
    for stage in ("capture", "score"):
        command = sub.add_parser(stage)
        command.add_argument("source", type=Path)
        command.add_argument("output", type=Path)
        if stage == "score":
            command.add_argument("sealed_sha")
    args = vars(cli.parse_args())
    {"capture": capture, "score": score}[args.pop("stage")](**args)
