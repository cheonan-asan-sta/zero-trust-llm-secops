"""Assess queryless PHP GET errors using earlier access and server error logs."""

import argparse
import hashlib
import re
from calendar import month_abbr
from collections import Counter, defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import yaml

from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_public_apache_transfer import observation_stream, records
from scripts.evaluate_public_openlitespeed import LABEL_MEMBER
from scripts.evaluate_wp_public_read_history import (
    FOOTER,
    PRIOR,
    SPLIT,
    WINDOW,
    guarded,
    inputs,
    read_member,
    same_origin,
)
from scripts.evaluate_wp_unseen_openlitespeed import thresholds
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.raw_observations import REQUEST, raw_time

PREVIOUS = "3376e11bc5a3890a1e144bad0315cda20033b3d2272958946a1ad70edd2aad95"
PHP = re.compile(r"/(?:[A-Za-z0-9_-]{1,80}/){0,8}[A-Za-z0-9_.-]{1,100}\.php")
CONTROL = re.compile(
    r"(?:^|/)(?:wp-(?:admin|includes|content|json)|admin|api|login|private)(?:/|$)", re.IGNORECASE
)
CONTROL_FILES = {"/wp-login.php", "/wp-cron.php", "/xmlrpc.php", "/wp-admin/admin-ajax.php"}
SERVER = re.compile(r"^([0-9-]{10}) [0-9:.]+ \[\w+\] \[\d+\] \[([^\]]+)\] (.*)$")
URI = re.compile(r"\bURI '(/[^']+)'")
ACCESS_MONTH = re.compile(r"\[\d{2}/([A-Z][a-z]{2})/(\d{4}):")
TARGET, EXACT, NAVIGATION, PUBLIC = 1, 2, 4, 8


def target_php(path):
    return path.endswith(".php") and not any(path.endswith(suffix) for suffix in CONTROL_FILES)


def observations(member_rows):
    for member_index, rows, baseline in member_rows:
        for index, (line, before) in enumerate(zip(rows, baseline, strict=True)):
            match = REQUEST.search(line)
            if before == 3 or not match or match[1] != "GET":
                continue
            path, status = match[2], match[3]
            target = (
                status.startswith("4")
                and target_php(path)
                and path.startswith("/")
                and not any(marker in path for marker in ("?", "#"))
            )
            footer = FOOTER.match(line, match.end())
            if not target and not (
                status == "200"
                and footer
                and footer[1].isdigit()
                and int(footer[1]) > 0
                and (PHP.fullmatch(path) or path == "/")
            ):
                continue
            yield member_index, index, line, before, path, status, target, footer


def capture_site(host, member_rows, inventory):
    flags = {index: bytearray(len(rows)) for index, rows, _ in member_rows}
    timed = []
    for member, i, line, before, path, status, target, footer in observations(member_rows):
        if target:
            flags[member][i] |= TARGET
        if not footer or not (PHP.fullmatch(path) or path == "/"):
            continue
        if target and (before != 2 or status != "404"):
            continue
        try:
            stamp = raw_time(line, 1735689600, 1767225600, source_timezone="UTC")
        except ValueError:
            inventory["unusable_access_timestamp"] += 1
            continue
        browser = hashlib.sha256((line.split(" ", 1)[0] + "\0" + footer[3]).encode()).digest()
        timed.append((stamp, member, i, browser, path, status, footer[2], line))

    successes = defaultdict(lambda: deque(maxlen=3))
    for stamp, member, i, browser, path, status, referrer, line in sorted(timed):
        if status == "200":
            earlier = successes[browser, path]
            if (not earlier or earlier[-1] != stamp) and not guarded(line):
                earlier.append(stamp)
            continue
        history = successes.get((browser, path), ())
        if not any(0 < stamp - visit <= WINDOW for visit in history):
            continue
        flags[member][i] |= EXACT
        if not same_origin(referrer, host):
            continue
        parsed = urlsplit(referrer)
        if parsed.query or parsed.fragment or parsed.path == path:
            continue
        from_page = "/" if not parsed.path else parsed.path
        previous_page = successes.get((browser, from_page), ())
        if sum(0 < stamp - visit <= WINDOW for visit in history) < 2 or not any(
            0 < stamp - visit <= WINDOW for visit in previous_page
        ):
            continue
        flags[member][i] |= NAVIGATION
        if path == "/index.php" and not CONTROL.search(path) and not guarded(line):
            flags[member][i] |= PUBLIC
    return flags


def error_inventory(archive, host, months):
    result = Counter()
    for name in archive.namelist():
        if f"/{host}/" not in name or not re.search(
            r"error[_.]log", name.rsplit("/", 1)[-1], re.IGNORECASE
        ):
            continue
        result["files"] += 1
        lines, _ = records(archive, name)
        for line in lines:
            result["rows"] += 1
            match = SERVER.match(line)
            if not match:
                continue
            result["timestamp_and_client_field"] += 1
            date, _, message = match.groups()
            if date[:7] not in months:
                continue
            result["access_month_overlap"] += 1
            if "does not allow serving as static file" in message and "access denied" in message:
                result["static_php_denials"] += 1
            uri = URI.search(message)
            if uri:
                result["has_request_path"] += 1
                if target_php(uri[1]):
                    result["has_php_path"] += 1
    return dict(result)


def prior_for(args, member, earlier):
    path = args.previous / earlier["file"]
    if earlier["site"] != member["site"] or fingerprint(path) != earlier["sha256"]:
        raise ValueError("previous correction differs")
    return path.read_bytes()


def global_error_inventory(archive, site_by_host, months_by_host):
    result = defaultdict(Counter)
    prefix = "organization-y/log/usr/local/lsws/logs/error.log"
    for name in archive.namelist():
        if not name.startswith(prefix):
            continue
        with observation_stream(archive, name) as stream:
            for raw in stream:
                match = SERVER.match(raw.decode("utf-8", errors="replace"))
                if not match:
                    continue
                date, connection, message = match.groups()
                _, separator, vhost = connection.partition("#")
                if not separator:
                    continue
                host = vhost.split(":", 1)[0].casefold()
                if host not in site_by_host or date[:7] not in months_by_host[host]:
                    continue
                site = site_by_host[host]
                result[site]["rows_with_vhost_in_access_month"] += 1
                uri = URI.search(message)
                if uri and target_php(uri[1]):
                    result[site]["has_php_request_path"] += 1
                if (
                    "does not allow serving as static file" in message
                    and "access denied" in message
                ):
                    result[site]["static_php_denials"] += 1
    return result


def capture(args, baseline, previous):
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = {}
    by_host = defaultdict(list)
    server = {}
    months_by_host = {}
    for index, member in enumerate(baseline["members"]):
        by_host[member["member"].split("/")[3].casefold()].append((index, member))
    with ZipFile(args.source) as archive:
        for host, members in by_host.items():
            inputs_by_member = []
            months = set()
            inventory = Counter()
            for index, member in members:
                rows, raw = read_member(args, archive, member)
                override = prior_for(args, member, previous["members"][index])
                current = bytes(
                    1 if old == 2 and correction == 2 else old
                    for old, correction in zip(raw, override, strict=True)
                )
                inputs_by_member.append((index, rows, current))
                for line in rows:
                    if found := ACCESS_MONTH.search(line):
                        months.add(found.groups())
            numeric = {
                f"{year}-{month:02}"
                for name, year in months
                for month, abbr in enumerate(month_abbr)
                if abbr == name
            }
            months_by_host[host] = numeric
            for index, values in capture_site(host, inputs_by_member, inventory).items():
                path = args.output / f"flags-{index:02}.bin"
                path.write_bytes(values)
                manifest[str(index)] = fingerprint(path)
            server[members[0][1]["site"]] = {**error_inventory(archive, host, numeric), **inventory}
        central = global_error_inventory(
            archive,
            {host: entries[0][1]["site"] for host, entries in by_host.items()},
            months_by_host,
        )
        for site, inventory in central.items():
            server[site]["global"] = dict(inventory)
    write(
        args.output / "seal.json",
        {
            "baseline_sha256": PRIOR,
            "previous_sha256": PREVIOUS,
            "split_sha256": SPLIT,
            "runner_sha256": fingerprint(Path(__file__)),
            "label_reads": 0,
            "flags": manifest,
            "server_errors_by_site": server,
        },
    )


def score(args, baseline, previous, split):
    seal_path = args.output / "seal.json"
    seal = read(seal_path)
    if seal["runner_sha256"] != fingerprint(Path(__file__)) or seal["label_reads"] != 0:
        raise ValueError("runner differs from sealed capture")
    phase = args.phase
    development = args.output / "development.json"
    selected = False
    if phase == "holdout":
        choice = read(args.output / "choice.json")
        if choice["development_sha256"] != fingerprint(development) or choice[
            "seal_sha256"
        ] != fingerprint(seal_path):
            raise ValueError("development selection differs")
        selected = choice["selected"]
    before, after, target_before, target_after = (counts() for _ in range(4))
    diagnostic = defaultdict(Counter)
    with ZipFile(args.source) as archive:
        rules = [tuple(rule["filter"]) for rule in yaml.safe_load(archive.read(LABEL_MEMBER))]
        for index, member in enumerate(baseline["members"]):
            if member["site"] not in split[phase]:
                continue
            rows, raw = read_member(args, archive, member)
            override = prior_for(args, member, previous["members"][index])
            flags = args.output / f"flags-{index:02}.bin"
            if fingerprint(flags) != seal["flags"][str(index)]:
                raise ValueError("candidate digest differs")
            for row, old, prev, bits in zip(rows, raw, override, flags.read_bytes(), strict=True):
                if old == 3:
                    continue
                truth = any(all(term in row for term in rule) for rule in rules)
                prior = False if old == 2 and prev == 2 else (None, False, True)[old]
                result = False if selected and bits & PUBLIC else prior
                record(before, truth, prior)
                record(after, truth, result)
                if bits & TARGET:
                    record(target_before, truth, prior)
                    record(target_after, truth, result)
                for flag, name in (
                    (EXACT, "same_path_success"),
                    (NAVIGATION, "same_origin_navigation"),
                    (PUBLIC, "approved_public_front_controller"),
                ):
                    if bits & flag:
                        if prior is not True:
                            raise ValueError("expected a prior alert")
                        diagnostic[name]["threat" if truth else "unmatched"] += 1
    write(
        args.output / f"{phase}.json",
        {
            "phase": phase,
            "before": metrics(before),
            "after": metrics(after),
            "target_before": metrics(target_before),
            "target_after": metrics(target_after),
            "evidence_on_existing_alerts": diagnostic,
            "targets": thresholds(metrics(after)),
            "lost_existing_detections": before["tp"] - after["tp"],
            "new_false_positives": 0,
            "removed_false_positives": before["fp"] - after["fp"],
            "selected": selected,
            "server_errors_by_site": {
                site: seal["server_errors_by_site"][site] for site in split[phase]
            },
            "seal_sha256": fingerprint(seal_path),
            "provider_calls": 0,
            "requests_replayed": 0,
        },
    )
    if phase == "development":
        candidate = diagnostic["approved_public_front_controller"]
        write(
            args.output / "choice.json",
            {
                "selected": candidate["unmatched"] > 0 and candidate["threat"] == 0,
                "development_sha256": fingerprint(development),
                "seal_sha256": fingerprint(seal_path),
            },
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "development", "holdout"))
    for name in ("source", "baseline", "split", "previous", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    baseline, split = inputs(args)
    if fingerprint(args.previous / "seal.json") != PREVIOUS or read(args.previous / "choice.json")[
        "selected"
    ] != [2]:
        raise ValueError("unexpected previous correction")
    previous = read(args.previous / "seal.json")
    if args.phase == "capture":
        capture(args, baseline, previous)
    else:
        score(args, baseline, previous, split)


if __name__ == "__main__":
    main()
