"""Validate login failure and previously missed HTTP events on frozen hosts."""

import argparse
import re
from collections import Counter, defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_get_navigation import previous_predictions, referring_page
from scripts.evaluate_wp_php_get_history import PREVIOUS
from scripts.evaluate_wp_public_read_history import FOOTER, inputs
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST, raw_features, raw_time
from scripts.f1_lab.web_refinement import RETENTION_FLAGS

LOGIN, FORM_VISIT, DIRECT_SIGNALS, DENIED_ROUTES = 1, 2, 4, 8
CANDIDATES = {
    DIRECT_SIGNALS: "two_prior_alerts_with_request_evidence",
    DENIED_ROUTES: "three_prior_distinct_denied_routes",
}
LOGIN_PATH = re.compile(r"/(?:[A-Za-z0-9_-]{1,80}/){0,6}wp-login\.php")


def observations(members, flags):
    for member, rows, old in members:
        for index, (line, prediction) in enumerate(zip(rows, old, strict=True)):
            hit = REQUEST.search(line)
            if prediction == 3 or not hit:
                continue
            method, target, status = hit.groups()
            parsed = target.split("?", 1)[0]
            login = method == "POST" and status.startswith("5") and LOGIN_PATH.fullmatch(parsed)
            if login:
                flags[member][index] = LOGIN
            form_view = method == "GET" and status == "200" and LOGIN_PATH.fullmatch(target)
            denies = method == "GET" and prediction == 2 and status in {"403", "404"}
            target_read = method == "GET" and prediction == 1 and status.startswith("2")
            if not (login or form_view or denies or target_read):
                continue
            footer = FOOTER.match(line, hit.end())
            if not footer or (form_view and not (footer[1].isdigit() and int(footer[1]) > 0)):
                continue
            try:
                uri = urlsplit(target)
                if uri.scheme or uri.netloc or not uri.path.startswith("/"):
                    continue
                stamp = raw_time(line, 1735689600, 1767225600, source_timezone="UTC")
            except ValueError:
                continue
            client = (line.split(" ", 1)[0], footer[3])
            yield stamp, member, index, client, uri.path, login, form_view, denies, footer[2], line


def capture_site(host, members):
    flags = {index: bytearray(len(rows)) for index, rows, _ in members}
    forms = {}
    history = defaultdict(lambda: deque(maxlen=64))
    for stamp, member, index, client, path, login, form, deny, referrer, line in sorted(
        observations(members, flags)
    ):
        if login:
            last = forms.get((client, path))
            if (
                last is not None
                and 0 < stamp - last <= 600
                and (
                    referring_page(referrer, host)
                    or referrer in {f"https://{host}{path}", f"http://{host}{path}"}
                )
            ):
                flags[member][index] |= FORM_VISIT
            continue
        if form:
            forms[client, path] = stamp
            continue
        previous = history.get(client, ())
        if deny:
            features = raw_features(line)
            history[client].append((stamp, path, any(features.get(k) for k in RETENTION_FLAGS)))
        else:
            distinct = {
                prior_path
                for at, prior_path, _ in previous
                if 0 < stamp - at <= 60 and prior_path != path
            }
            direct = {
                prior_path
                for at, prior_path, strong in previous
                if 0 < stamp - at <= 60 and prior_path != path and strong
            }
            if len(direct) >= 2:
                flags[member][index] |= DIRECT_SIGNALS
            if len(distinct) >= 3:
                flags[member][index] |= DENIED_ROUTES
    return flags


def inputs_for_hosts(args, baseline, previous):
    grouped = defaultdict(list)
    for index, spec in enumerate(baseline["members"]):
        grouped[spec["member"].split("/")[3].casefold()].append((index, spec))
    with ZipFile(args.source) as archive:
        for host, entries in grouped.items():
            yield (
                host,
                [
                    (
                        index,
                        *previous_predictions(
                            args, spec, {"archive": archive, "entry": previous[index]}
                        ),
                    )
                    for index, spec in entries
                ],
            )


def capture(args, baseline, previous):
    args.output.mkdir(parents=True, exist_ok=False)
    digests = {}
    for host, members in inputs_for_hosts(args, baseline, previous):
        for index, values in capture_site(host, members).items():
            path = args.output / f"flags-{index:02}.bin"
            path.write_bytes(values)
            digests[str(index)] = fingerprint(path)
    write(
        args.output / "seal.json",
        {
            "runner": fingerprint(Path(__file__)),
            "prior": PREVIOUS,
            "split": fingerprint(args.split),
            "files": digests,
            "label_reads": 0,
        },
    )


def score(args, baseline, previous, sites):
    seal_path = args.output / "seal.json"
    seal = read(seal_path)
    if (
        seal["runner"] != fingerprint(Path(__file__))
        or seal["prior"] != PREVIOUS
        or seal["split"] != fingerprint(args.split)
        or seal["label_reads"] != 0
    ):
        raise ValueError("capture seal differs")
    selected = []
    if args.phase == "holdout":
        choice = read(args.output / "choice.json")
        if choice["seal"] != fingerprint(seal_path) or choice["development"] != fingerprint(
            args.output / "development.json"
        ):
            raise ValueError("selection seal differs")
        selected = choice["selected"]
    before, after = counts(), counts()
    diagnostics = {name: Counter() for name in CANDIDATES.values()}
    login = Counter()
    misses = Counter()
    with ZipFile(args.source) as z:
        rules = [tuple(r["filter"]) for r in yaml.safe_load(z.read(LABEL_MEMBER))]
        for index, spec in enumerate(baseline["members"]):
            if spec["site"] not in sites:
                continue
            rows, old = previous_predictions(args, spec, {"archive": z, "entry": previous[index]})
            path = args.output / f"flags-{index:02}.bin"
            if fingerprint(path) != seal["files"][str(index)]:
                raise ValueError("sealed classification differs")
            for row, prediction, bits in zip(rows, old, path.read_bytes(), strict=True):
                if prediction == 3:
                    continue
                truth = any(all(term in row for term in rule) for rule in rules)
                base = (None, False, True)[prediction]
                label = "matched" if truth else "unmatched"
                if bits & LOGIN:
                    login[label] += 1
                    if base:
                        login[f"alert_{label}"] += 1
                    if bits & FORM_VISIT:
                        login[f"form_visit_{label}"] += 1
                if truth and prediction != 2:
                    match = REQUEST.search(row)
                    misses[f"{match[1]}_{match[3][0]}xx" if match else "unparsed"] += 1
                for flag, name in CANDIDATES.items():
                    if bits & flag:
                        if base is not False:
                            raise ValueError("unexpected candidate on existing alert")
                        diagnostics[name][label] += 1
                record(before, truth, base)
                record(after, truth, True if any(bits & k for k in selected) else base)
    out = args.output / f"{args.phase}.json"
    write(
        out,
        {
            "before": metrics(before),
            "after": metrics(after),
            "login_5xx": login,
            "missed_request_groups": misses,
            "candidates": diagnostics,
            "targets": thresholds(metrics(after)),
            "selected": selected,
            "lost_existing_detections": 0,
            "new_false_positives": after["fp"] - before["fp"],
            "recovered_threats": after["tp"] - before["tp"],
            "requests_replayed": 0,
            "provider_calls": 0,
        },
    )
    if args.phase == "development":
        write(
            args.output / "choice.json",
            {
                "selected": [
                    k
                    for k, v in CANDIDATES.items()
                    if diagnostics[v]["matched"] and not diagnostics[v]["unmatched"]
                ],
                "seal": fingerprint(seal_path),
                "development": fingerprint(out),
            },
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "development", "holdout"))
    for name in ("source", "baseline", "split", "previous", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    baseline, split = inputs(args)
    prior = args.previous / "seal.json"
    if fingerprint(prior) != PREVIOUS or read(args.previous / "choice.json")["selected"] != [2]:
        raise ValueError("unexpected prior correction")
    previous = read(prior)["members"]
    if args.phase == "capture":
        capture(args, baseline, previous)
    else:
        score(args, baseline, previous, split[args.phase])


if __name__ == "__main__":
    main()
