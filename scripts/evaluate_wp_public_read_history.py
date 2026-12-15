"""Evaluate WordPress false-alert corrections with a frozen vhost holdout."""

import argparse
import hashlib
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_apache_transfer import records
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_owned_navigation_fixed import asset_read, load_sources
from scripts.evaluate_wp_public_contracts_fixed import usable_target
from scripts.evaluate_wp_unseen_openlitespeed import SOURCE_SHA, thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST, raw_features, raw_time
from scripts.f1_lab.raw_semantics import semantic_observations
from scripts.f1_lab.web_refinement import RETENTION_FLAGS

PRIOR = "8bbf05e0d83628001896e46f34f5ab694aed15def5050203f399684008e4949d"
SPLIT = "df902a6c79210452b27b03762dc4bde25a0fc31a12a22c4eec7f9cf3117b933e"
ORIGINAL_WORKBOOK = "f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d"
FOOTER = re.compile(r' ([-0-9]+) "([^"]{0,4096})" "([^"]{1,4096})"(?: |$)')
PUBLIC_FIXED = {"/", "/index.php", "/robots.txt", "/favicon.ico"}
PUBLIC_SLUG = re.compile(
    r"/(?:[A-Za-z0-9][A-Za-z0-9_-]{0,79}/){0,6}[A-Za-z0-9][A-Za-z0-9_-]{0,79}/?"
)
CONTROL_PATH = re.compile(
    r"(?:^|/)(?:wp-(?:admin|includes|content|json)|admin|login|users?|api|private|backup)(?:/|$)",
    re.IGNORECASE,
)
ARMS = {
    1: "published_static_read",
    2: "known_public_read_error_after_success",
    3: "public_permalink_error_after_success",
}
WINDOW = 600


def same_origin(value, host):
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme in {"http", "https"}
            and parsed.hostname == host
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def observed_read(line, host, core, catalog):
    match = REQUEST.search(line)
    if not match or match[1] != "GET":
        return None
    target, status = match[2], match[3]
    uri = usable_target(target)
    footer = FOOTER.match(line, match.end())
    if not uri or not footer or status not in {"200", "304", "404", "503"}:
        return None
    if len(footer[1]) > 16 or not (footer[1] == "-" or footer[1].isdigit()):
        return None
    origin = same_origin(footer[2], host)
    if not uri.query and "?" not in target and target in PUBLIC_FIXED:
        arm = 2
    elif asset_read(uri, status, None, core, catalog):
        arm = 1
    elif (
        not uri.query
        and "?" not in target
        and PUBLIC_SLUG.fullmatch(uri.path)
        and not CONTROL_PATH.search(uri.path)
    ):
        arm = 3
    else:
        return None
    browser = hashlib.sha256((line.split(" ", 1)[0] + "\0" + footer[3]).encode()).digest()
    try:
        timestamp = raw_time(line, 1735689600, 1767225600, source_timezone="UTC")
    except ValueError:
        return None
    return timestamp, (browser, target), status, origin, footer[1], arm


def guarded(line):
    raw = raw_features(line)
    semantic = semantic_observations(line)
    return (
        not semantic["http_semantic_available"]
        or semantic["http_semantic_parse_error"]
        or semantic["http_encoding_replacement"]
        or semantic["http_user_agent_kind"] != "browser"
        or any(raw.get(flag) or semantic.get(flag) for flag in RETENTION_FLAGS)
    )


def proposals(rows, baseline, host, core, catalog):
    timed = []
    for index, line in enumerate(rows):
        if baseline[index] != 3 and (event := observed_read(line, host, core, catalog)):
            timed.append((event[0], index, *event[1:]))
    results = bytearray(len(rows))
    successes = {}
    for stamp, index, key, code, origin, size, arm in sorted(timed):
        previous = successes.get(key)
        recent = previous is not None and 0 < stamp - previous[0] <= WINDOW
        candidate = baseline[index] == 2 and (
            (
                arm == 1
                and origin
                and (code == "304" or code == "200" and int(size if size != "-" else 0) > 0)
            )
            or (
                arm in {2, 3}
                and code in {"404", "503"}
                and recent
                and (origin or arm == 2)
                and previous[1] >= (2 if arm == 3 else 1)
            )
        )
        # An allow-listed filename is not enough if the archived request carries attack evidence.
        if candidate and not guarded(rows[index]):
            results[index] = arm
        if (
            code == "200"
            and size not in {"-", "0"}
            and (previous is None or stamp > previous[0])
            and not guarded(rows[index])
        ):
            successes[key] = (stamp, previous[1] + 1 if recent else 1)
    return results


def inputs(args):
    base = args.baseline
    seal = read(base / "seal.json")
    split = read(args.split)
    if (
        fingerprint(base / "seal.json") != PRIOR
        or fingerprint(args.split) != SPLIT
        or split["input_seal_sha256"] != PRIOR
        or fingerprint(args.source) != SOURCE_SHA
    ):
        raise ValueError("frozen source or split differs")
    return seal, split


def read_member(args, archive, member):
    rows, raw_sha = records(archive, member["member"])
    path = args.baseline / member["predictions"]
    prediction = path.read_bytes()
    if (
        raw_sha != member["observations_sha256"]
        or fingerprint(path) != member["predictions_sha256"]
        or len(prediction) != len(rows)
        or not set(prediction) <= {0, 1, 2, 3}
    ):
        raise ValueError("observations or original predictions differ")
    return rows, prediction


def capture(args):
    seal, split = inputs(args)
    core, catalog = load_sources(args.core, args.navigation, args.manifests, ORIGINAL_WORKBOOK)
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = []
    with ZipFile(args.source) as archive:
        for i, member in enumerate(seal["members"]):
            rows, baseline = read_member(args, archive, member)
            host = member["member"].split("/")[3].casefold()
            destination = args.output / f"candidates-{i:02}.bin"
            destination.write_bytes(proposals(rows, baseline, host, core, catalog))
            manifest.append(
                {
                    "site": member["site"],
                    "file": destination.name,
                    "sha256": fingerprint(destination),
                }
            )
    write(
        args.output / "seal.json",
        {
            "baseline_sha256": PRIOR,
            "split_sha256": SPLIT,
            "runner_sha256": fingerprint(Path(__file__)),
            "core": fingerprint(args.core),
            "navigation": fingerprint(args.navigation),
            "manifests": [fingerprint(p / "seal.json") for p in args.manifests],
            "sites": split,
            "members": manifest,
            "label_reads": 0,
        },
    )
    print("Candidate predictions sealed")


def score(args, phase):
    baseline, split = inputs(args)
    manifest = read(args.output / "seal.json")
    if manifest["runner_sha256"] != fingerprint(Path(__file__)) or manifest["label_reads"] != 0:
        raise ValueError("candidate predictions are not sealed")
    if phase == "holdout":
        selection = read(args.output / "choice.json")
        if selection["development_report_sha256"] != fingerprint(
            args.output / "development.json"
        ) or (selection["candidate_seal_sha256"] != fingerprint(args.output / "seal.json")):
            raise ValueError("development selection differs")
        selected = set(selection["selected"])
    else:
        selected = set()
    classifications = {name: counts() for name in ("baseline", "selected")}
    baselines_by_site = defaultdict(lambda: {"baseline": counts(), "selected": counts()})
    matches = defaultdict(Counter)
    transitions = Counter()
    with ZipFile(args.source) as archive:
        labels = archive.read(LABEL_MEMBER)
        rules = [tuple(rule["filter"]) for rule in yaml.safe_load(labels)]
        for m, d in zip(baseline["members"], manifest["members"], strict=True):
            if m["site"] != d["site"]:
                raise ValueError("site identity differs")
            if m["site"] not in split[phase]:
                continue
            rows, previous = read_member(args, archive, m)
            path = args.output / d["file"]
            if fingerprint(path) != d["sha256"]:
                raise ValueError("candidate prediction digest differs")
            for row, old, proposal in zip(rows, previous, path.read_bytes(), strict=True):
                if old == 3:
                    continue
                truth = any(all(term in row for term in terms) for terms in rules)
                before = (None, False, True)[old]
                if proposal:
                    if before is not True or proposal not in ARMS:
                        raise ValueError("unexpected candidate")
                    matches[proposal]["threat" if truth else "normal"] += 1
                after = False if proposal in selected else before
                if before is True and after is False:
                    transitions[
                        "lost_existing_detections" if truth else "removed_false_positives"
                    ] += 1
                for group in (classifications, baselines_by_site[m["site"]]):
                    record(group["baseline"], truth, before)
                    record(group["selected"], truth, after)
    scores = {name: metrics(c) for name, c in classifications.items()}
    report = {
        "phase": phase,
        "metrics": scores,
        "targets": thresholds(scores["selected"]),
        "by_site": {
            key: {name: metrics(c) for name, c in vals.items()}
            for key, vals in baselines_by_site.items()
        },
        "candidate_matches": {ARMS[key]: dict(vals) for key, vals in matches.items()},
        "transitions": {
            key: transitions[key] for key in ("lost_existing_detections", "removed_false_positives")
        },
        "new_false_positives": 0,
        "labels_sha256": hashlib.sha256(labels).hexdigest(),
        "candidate_seal_sha256": fingerprint(args.output / "seal.json"),
        "requests_replayed": 0,
        "provider_calls": 0,
    }
    out = args.output / f"{phase}.json"
    write(out, report)
    if phase == "development":
        selection = [
            key for key, vals in sorted(matches.items()) if vals["normal"] and not vals["threat"]
        ]
        write(
            args.output / "choice.json",
            {
                "selected": selection,
                "arms": [ARMS[key] for key in selection],
                "development_report_sha256": fingerprint(out),
                "candidate_seal_sha256": fingerprint(args.output / "seal.json"),
            },
        )
    print(phase, report["candidate_matches"], report["transitions"], scores)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    stages = parser.add_subparsers(dest="phase", required=True)
    for phase in ("capture", "development", "holdout"):
        command = stages.add_parser(phase)
        for name in ("source", "baseline", "split", "output"):
            command.add_argument(name, type=Path)
        if phase == "capture":
            command.add_argument("core", type=Path)
            command.add_argument("navigation", type=Path)
            command.add_argument("manifests", type=Path, nargs="+")
    args = parser.parse_args()
    if args.phase == "capture":
        capture(args)
    else:
        score(args, args.phase)
