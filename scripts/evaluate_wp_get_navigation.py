"""Evaluate offline WordPress GET 404 corrections backed by earlier navigation."""

import argparse
import hashlib
import re
from collections import Counter, defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_php_get_history import PREVIOUS, prior_for
from scripts.evaluate_wp_public_read_history import (
    CONTROL_PATH,
    FOOTER,
    PUBLIC_SLUG,
    guarded,
    inputs,
    read_member,
    same_origin,
)
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST, raw_time

TARGET, EXACT, SLASH = 1, 2, 4
ARMS = {
    EXACT: "same_route_and_recent_referrer",
    SLASH: "trailing_slash_variant_and_recent_referrer",
}
NAVIGATION_WINDOW = 600
HISTORY_WINDOW = 86400
STATIC_SUFFIX = re.compile(
    r"\.(?:css|js|png|gif|ico|jpe?g|webp|woff2?|ttf|svg|eot)$", re.IGNORECASE
)
OTHER_ENDPOINTS = ("/wp-login.php", "/wp-cron.php", "/xmlrpc.php", "/wp-admin/admin-ajax.php")
RESTRICTED = re.compile(
    r"(?:^|/)(?:auth|account|accounts|signin|sign-in|logout|register|security|settings|dashboard|config|"
    r"session|sessions|oauth|sso|cgi-bin|administrator|wp-login|wp-signup|wp-cron|xmlrpc)(?:/|$)",
    re.IGNORECASE,
)


def general_path(target):
    try:
        uri = urlsplit(target)
    except ValueError:
        return False
    path = uri.path.rstrip("/")
    return (
        bool(path)
        and not uri.query
        and not path.endswith((*OTHER_ENDPOINTS, ".php"))
        and "/wp-json/" not in path
        and not STATIC_SUFFIX.search(path)
    )


def page(path):
    return path == "/" or (
        bool(PUBLIC_SLUG.fullmatch(path))
        and not CONTROL_PATH.search(path)
        and not RESTRICTED.search(path)
    )


def referring_page(referrer, host):
    if not same_origin(referrer, host):
        return None
    url = urlsplit(referrer)
    try:
        expected_port = 443 if url.scheme == "https" else 80
        if url.port not in {None, expected_port} or url.query or url.fragment or "?" in referrer:
            return None
    except ValueError:
        return None
    path = url.path or "/"
    return path if page(path) else None


def capture_site(host, members):
    flags = {index: bytearray(len(rows)) for index, rows, _ in members}
    timed = []
    for member, rows, baseline in members:
        for index, (line, old) in enumerate(zip(rows, baseline, strict=True)):
            hit = REQUEST.search(line)
            if old == 3 or not hit or hit[1] != "GET":
                continue
            path, status = hit[2], hit[3]
            target = status.startswith("4") and general_path(path)
            if target:
                flags[member][index] = TARGET
            successful = status == "200" and old == 1
            if not (successful or target and status == "404" and old == 2) or not page(path):
                continue
            if not (footer := FOOTER.match(line, hit.end())):
                continue
            if successful and not (footer[1].isdigit() and int(footer[1]) > 0):
                continue
            try:
                stamp = raw_time(line, 1735689600, 1767225600, source_timezone="UTC")
            except ValueError:
                continue
            browser = hashlib.sha256((line.split(" ", 1)[0] + "\0" + footer[3]).encode()).digest()
            timed.append((stamp, member, index, path, browser, successful, footer[2], line))
    history = defaultdict(lambda: deque(maxlen=3))
    for stamp, member, index, path, browser, successful, referrer, line in sorted(timed):
        if successful:
            prior = history.get((browser, path))
            if (not prior or prior[-1] != stamp) and not guarded(line):
                history[browser, path].append(stamp)
            continue
        origin = referring_page(referrer, host)
        if not origin or origin.rstrip("/") == path.rstrip("/"):
            continue
        if not any(
            0 < stamp - seen <= NAVIGATION_WINDOW for seen in history.get((browser, origin), ())
        ):
            continue
        variant = path[:-1] if path.endswith("/") else path + "/"
        for route, arm in ((path, EXACT), (variant, SLASH)):
            earlier = history.get((browser, route), ())
            if sum(0 < stamp - seen <= HISTORY_WINDOW for seen in earlier) >= 2 and not guarded(
                line
            ):
                flags[member][index] |= arm
    return flags


def previous_predictions(args, spec, prior):
    rows, baseline = read_member(args, prior["archive"], spec)
    previous = prior_for(args, spec, prior["entry"])
    return rows, bytes(
        1 if old == 2 and correction == 2 else old
        for old, correction in zip(baseline, previous, strict=True)
    )


def capture(args, baseline, previous):
    args.output.mkdir(parents=True, exist_ok=False)
    grouped = defaultdict(list)
    for index, spec in enumerate(baseline["members"]):
        grouped[spec["member"].split("/")[3].casefold()].append((index, spec))
    captures = {}
    with ZipFile(args.source) as archive:
        for host, entries in grouped.items():
            members = [
                (
                    index,
                    *previous_predictions(
                        args, spec, {"archive": archive, "entry": previous[index]}
                    ),
                )
                for index, spec in entries
            ]
            for index, values in capture_site(host, members).items():
                path = args.output / f"flags-{index:02}.bin"
                path.write_bytes(values)
                captures[str(index)] = fingerprint(path)
    write(
        args.output / "seal.json",
        {
            "runner": fingerprint(Path(__file__)),
            "baseline": fingerprint(args.baseline / "seal.json"),
            "split": fingerprint(args.split),
            "previous": PREVIOUS,
            "label_reads": 0,
            "flags": captures,
        },
    )


def score(args, baseline, previous, sites):
    seal_path = args.output / "seal.json"
    seal = read(seal_path)
    if (
        seal["runner"] != fingerprint(Path(__file__))
        or seal["label_reads"] != 0
        or seal["previous"] != PREVIOUS
        or seal["split"] != fingerprint(args.split)
        or seal["baseline"] != fingerprint(args.baseline / "seal.json")
    ):
        raise ValueError("capture differs from the frozen inputs")
    selected = ()
    if args.phase == "holdout":
        choice = read(args.output / "choice.json")
        if choice["development"] != fingerprint(args.output / "development.json") or choice[
            "seal"
        ] != fingerprint(seal_path):
            raise ValueError("development choice is not sealed")
        selected = choice["selected"]
    full = (counts(), counts())
    target = (counts(), counts())
    arms = {name: Counter() for name in ARMS.values()}
    transitions = Counter()
    with ZipFile(args.source) as archive:
        terms = archive.read(LABEL_MEMBER)
        rules = [tuple(rule["filter"]) for rule in yaml.safe_load(terms)]
        for index, spec in enumerate(baseline["members"]):
            if spec["site"] not in sites:
                continue
            rows, baseline_values = previous_predictions(
                args, spec, {"archive": archive, "entry": previous[index]}
            )
            path = args.output / f"flags-{index:02}.bin"
            if fingerprint(path) != seal["flags"][str(index)]:
                raise ValueError("candidate prediction differs")
            for line, old, flag in zip(rows, baseline_values, path.read_bytes(), strict=True):
                if old == 3:
                    continue
                truth = any(all(term in line for term in rule) for rule in rules)
                before = (None, False, True)[old]
                for arm, name in ARMS.items():
                    if flag & arm:
                        if before is not True or not flag & TARGET:
                            raise ValueError("candidate outside prior target alerts")
                        arms[name]["threat" if truth else "unmatched"] += 1
                after = False if any(flag & arm for arm in selected) else before
                if before is True and after is False:
                    transitions[
                        "lost_existing_detections" if truth else "removed_false_positives"
                    ] += 1
                record(full[0], truth, before)
                record(full[1], truth, after)
                if flag & TARGET:
                    record(target[0], truth, before)
                    record(target[1], truth, after)
    path = args.output / f"{args.phase}.json"
    write(
        path,
        {
            "sites": sites,
            "before": metrics(full[0]),
            "after": metrics(full[1]),
            "target_before": metrics(target[0]),
            "target_after": metrics(target[1]),
            "arms": arms,
            "selected": selected,
            "targets": thresholds(metrics(full[1])),
            "removed_false_positives": transitions["removed_false_positives"],
            "lost_existing_detections": transitions["lost_existing_detections"],
            "new_false_positives": 0,
            "label_sha256": hashlib.sha256(terms).hexdigest(),
            "provider_calls": 0,
            "requests_replayed": 0,
        },
    )
    if args.phase == "development":
        write(
            args.output / "choice.json",
            {
                "selected": [
                    arm
                    for arm, name in ARMS.items()
                    if arms[name]["unmatched"] and not arms[name]["threat"]
                ],
                "development": fingerprint(path),
                "seal": fingerprint(seal_path),
            },
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "development", "holdout"))
    for name in ("source", "baseline", "split", "previous", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    baseline, split = inputs(args)
    seal = args.previous / "seal.json"
    if fingerprint(seal) != PREVIOUS or read(args.previous / "choice.json")["selected"] != [2]:
        raise ValueError("unexpected prior correction")
    previous = read(seal)["members"]
    if args.phase == "capture":
        capture(args, baseline, previous)
    else:
        score(args, baseline, previous, split[args.phase])


if __name__ == "__main__":
    main()
