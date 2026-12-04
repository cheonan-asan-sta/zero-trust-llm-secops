"""Compare public package bytes and an owned WordPress profile response with fixed log entries."""

import argparse
import hashlib
import re
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from zipfile import ZipFile

from scripts.compare_wp_temporal_corrections import PARTITION_SHA
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_wp_legacy_empty_statistics import CORE, holdout
from scripts.evaluate_wp_public_contracts_fixed import usable_target, wp_document
from scripts.evaluate_wp_response_disclosure import labels, measured, publisher_digest, workbook

PROFILE = "/wp-admin/profile.php"
ADMIN_IDS = {"wpwrap", "adminmenu", "wpcontent", "wpbody-content"}
STATIC_NAME = r"(?:[A-Za-z0-9_.-]{1,90}/){0,18}[A-Za-z0-9_.-]{1,90}\.(?:js|css|woff2?|ttf|jpe?g|png|webp|svg|gif|ico|eot)"
STATIC_CORE = re.compile(r"/(?:wp-includes|wp-admin)/" + STATIC_NAME)
STATIC_PACKAGE = re.compile(r"/wp-content/(plugins|themes)/([a-z0-9][a-z0-9-]{0,80})/(" + STATIC_NAME + ")")
CACHE = re.compile(r"ver=([0-9]{1,8}(?:\.[0-9]{1,7}){0,4}|[a-f0-9]{16,64})")
SHA256 = re.compile(r"[a-f0-9]{64}")


class ProfileMarkup(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = set()
        self.admin = False

    def handle_starttag(self, tag, attributes):
        attr = dict(attributes)
        if "id" in attr:
            self.ids.add(attr["id"])
        if tag == "body":
            classes = (attr.get("class") or "").split()
            self.admin = "wp-admin" in classes and "profile-php" in classes


def profile_read(route, status, reply):
    if route != PROFILE or status != "200" or not wp_document(reply):
        return False
    doc = ProfileMarkup()
    doc.feed(reply)
    return doc.admin and ADMIN_IDS <= doc.ids


def manifest_hashes(value):
    values = value if isinstance(value, list) else [value]
    if values and all(isinstance(item, str) and SHA256.fullmatch(item) for item in values):
        return set(values)
    return set()


def load_sources(core, navigation, manifests, source_sha):
    if fingerprint(core) != CORE:
        raise ValueError("unexpected core package")
    owned = read(navigation)
    if owned["core_sha256"] != CORE or owned["provider_calls"] or owned["requests_replayed"]:
        raise ValueError("unexpected loopback fixture provenance")
    checks = owned["checks"]
    pair = checks["admin_screens"][PROFILE]
    admin, guest = pair["admin"], pair["guest"]
    if (admin["status"] != 200 or not admin["html"] or not admin["admin_wrapper"]
            or not admin["admin_body"] or not admin["profile_body"]
            or guest["status"] != 302 or not guest["login_redirect"] or guest["admin_wrapper"]):
        raise ValueError("owned profile fixture did not separate authenticated and guest views")
    core_assets = {}
    with ZipFile(core) as package:
        for obj in package.infolist():
            route = "/" + obj.filename.removeprefix("wordpress/")
            if obj.filename.startswith("wordpress/") and STATIC_CORE.fullmatch(route) and not obj.is_dir():
                core_assets[route] = hashlib.sha256(package.read(obj)).hexdigest()
    samples = checks["static_assets"]
    if len(samples) < 4 or not all(
        case["status"] == 200 and case["same_version_bytes"] and case["same_version_status"]
        and case["mime"] and core_assets.get(route) == case["sha256"]
        for route, case in samples.items()
    ):
        raise ValueError("owned static samples did not match the publisher core bytes")
    catalog = defaultdict(dict)
    for directory in manifests:
        lock = read(directory / "seal.json")
        if lock["source_sha256"] != source_sha:
            raise ValueError("asset manifest pinned to a different source")
        for file, sha in lock["manifest_pins"].items():
            manifest = directory / file
            if manifest.parent != directory or fingerprint(manifest) != sha:
                raise ValueError("asset manifest differs from its seal")
            release = read(manifest)
            kind = "plugins" if "plugin" in release else "themes"
            slug = release.get("plugin") if kind == "plugins" else release.get("theme")
            for name, entry in release["files"].items():
                route = f"/wp-content/{kind}/{slug}/{name}"
                if not STATIC_PACKAGE.fullmatch(route) or {"..", "."} & set(route.split("/")):
                    continue
                if digests := manifest_hashes(entry.get("sha256")):
                    release_digests = catalog[route].setdefault(release["version"], set())
                    release_digests.update(digests)
    return core_assets, dict(catalog)


def asset_read(uri, status, reply, core_assets, catalog):
    if status not in {"200", "304"}:
        return None
    cache = CACHE.fullmatch(uri.query)
    if uri.query and cache is None:
        return None
    version = cache[1] if cache else ""
    core_digest = core_assets.get(uri.path)
    if core_digest:
        evidence = "core_package_static"
        expected = {core_digest}
    else:
        package = catalog.get(uri.path)
        if not package:
            return None
        exact = package.get(version)
        if exact:
            evidence = "versioned_package_static"
            expected = exact
        elif not version:
            evidence = "unversioned_package_static"
            expected = set().union(*package.values())
        else:
            return None
    if reply not in ("", None):
        if not isinstance(reply, str) or hashlib.sha256(reply.encode("utf-8")).hexdigest() not in expected:
            return None
        evidence += "_bytes"
    return evidence


def capture(args):
    source_sha = publisher_digest(args.source)
    prior, protected = holdout(args.partitions, args.previous, args.protected)
    reach = {i for i, _, current, _ in prior if current is True and i not in protected}
    core, catalog = load_sources(args.core, args.navigation, args.manifests, source_sha)
    recognized = []
    with workbook(args.source) as sheet:
        rows = sheet.iter_rows(values_only=True, max_col=25)
        header = next(rows)
        columns = [header.index(k) for k in ("request_line_method", "request_line_url", "request_body",
                                            "response_status", "response_body")]
        for i, row in enumerate(rows, 1):
            if i not in reach:
                continue
            method, target, body, status, reply = (row[index] for index in columns)
            if method != "GET" or body not in ("", None):
                continue
            uri = usable_target(target)
            if uri is None or (not uri.query and "?" in target):
                continue
            if profile_read(target, str(status), reply):
                recognized.append([i, True, "served_account_profile"])
            elif evidence := asset_read(uri, str(status), reply, core, catalog):
                recognized.append([i, True, evidence])
    args.output.mkdir(parents=True, exist_ok=False)
    write(args.output / "plan.json", {
        "source_sha256":source_sha, "partition_sha256":PARTITION_SHA,
        "baseline_sha256":fingerprint(args.previous), "protected_sha256":fingerprint(args.protected),
        "runner_sha256":fingerprint(Path(__file__)), "navigation_receipt_sha256":fingerprint(args.navigation),
        "package_manifest_seals":[fingerprint(p / "seal.json") for p in args.manifests],
        "registered_core_assets":len(core), "registered_package_assets":len(catalog),
        "rule_reach":Counter(reason for _, _, reason in recognized),
        "target_labels_opened":False, "provider_calls":0, "requests_replayed":0,
    })
    write(args.output / "candidates.json", recognized)
    write(args.output / "seal.json", {
        name:fingerprint(args.output / (name + ".json")) for name in ("plan", "candidates")
    })


def score(args):
    previous, protected = holdout(args.partitions, args.previous, args.protected)
    folder = args.output
    plan = read(folder / "plan.json")
    seal = read(folder / "seal.json")
    if (set(seal) != {"plan", "candidates"}
            or any(fingerprint(folder / (key + ".json")) != sha for key, sha in seal.items())
            or publisher_digest(args.source) != plan["source_sha256"]
            or fingerprint(args.previous) != plan["baseline_sha256"]
            or fingerprint(Path(__file__)) != plan["runner_sha256"]
            or plan["target_labels_opened"] is not False):
        raise ValueError("capture seal is inconsistent")
    rows = read(folder / "candidates.json")
    candidates = {i: reason for i, _, reason in rows}
    orig = {i: before for i, _, before, _ in previous}
    if (len(rows) != len(candidates)
            or any(i in protected or before is not True or orig.get(i) is not True for i,before,_ in rows)):
        raise ValueError("protected or previously accepted decision reached")
    truth = labels(args.source, set(orig))
    details = defaultdict(Counter)
    for i, reason in candidates.items():
        details[reason]["normal" if truth[i] == "normal" else "threat"] += 1
    outcome = measured((truth[i],old,False if i in candidates else old,group)
                       for i,_,old,group in previous)
    write(folder / "report.json", {"candidate_coverage":details,"all_candidates_comparison":outcome,
                                   "provider_calls":0,"requests_replayed":0})
    print(dict(details))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    for mode in ("capture", "score"):
        command = sub.add_parser(mode)
        for param in ("source", "partitions", "previous", "protected", "output"):
            command.add_argument(param, type=Path)
        if mode == "capture":
            command.add_argument("core", type=Path)
            command.add_argument("navigation", type=Path)
            command.add_argument("manifests", type=Path, nargs="+")
    args = cli.parse_args()
    {"capture":capture, "score":score}[args.mode](args)
