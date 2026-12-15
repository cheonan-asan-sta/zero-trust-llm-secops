"""Correlate real local WordPress login outcomes with gateway and PHP logs."""

import argparse
import json
import os
import re
from collections import defaultdict
from datetime import UTC, datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from secrets import token_hex
from threading import Thread
from time import time_ns
from urllib.parse import parse_qsl
from uuid import uuid4

import httpx

from scripts.evaluate_local_remote_holdout import fingerprint, write
from scripts.evaluate_public_apache_transfer import forecast, frozen_model
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.web_residual import WebResidualRefinement
from scripts.run_wordpress_admin_access_acceptance import fixture_helper

TARGET = "/wp-login.php"
PLUGIN = Path(__file__).with_name("fixtures") / "wordpress_login_telemetry.php"
HELPER_SHA = "e37fbf234b1af401b64080826b3dfbc97fa50e426db89f9a834e93926c52103c"
REQUEST_ID = re.compile(r"[0-9a-f]{32}")
CREDENTIAL_VALUE = re.compile(r"[A-Za-z0-9_]{1,80}")
USER_AGENT = "Mozilla/5.0 (Local WordPress fixture)"
# Label independently by account policy in the experiment, with health incidents counted separately.
CASES = {
    "normal_login": ("admin", "", 302, False),
    "normal_login_post_auth_fault": ("admin", "after", 503, False),
    "normal_typo": ("typo", "", 200, False),
    "restricted_login": ("restricted", "", 200, True),
    "restricted_login_post_auth_fault": ("restricted", "after", 503, True),
}
FAULT_WITHOUT_AUTH = ("admin", "before", 503, None)


def ms():
    return time_ns() // 1_000_000


def events_by_id(rows):
    result = defaultdict(list)
    for row in rows:
        key = row.get("request_id")
        if isinstance(key, str) and REQUEST_ID.fullmatch(key):
            result[key].append(row)
    return result


def correlate(access, auth, errors, baseline):
    """Only alter the offline threat decision when the joined evidence is complete."""
    start, end = access.get("start_ms"), access.get("end_ms")
    request_id = access.get("request_id")
    status = access.get("status")
    if (
        not isinstance(request_id, str)
        or not REQUEST_ID.fullmatch(request_id)
        or type(start) is not int
        or type(end) is not int
        or type(status) is not int
        or access.get("ordinary_form") is not True
        or access.get("method") != "POST"
        or access.get("route") != TARGET
        or not 0 <= end - start <= 10_000
        or len(auth) != 1
        or len(errors) > 1
    ):
        return baseline, "review"
    event = auth[0]
    if (
        event.get("request_id") != request_id
        or type(event.get("at_ms")) is not int
        or not start <= event["at_ms"] <= end
    ):
        return baseline, "review"
    fault = errors[0] if errors else None
    if fault and (
        fault.get("request_id") != request_id
        or type(fault.get("at_ms")) is not int
        or not event["at_ms"] <= fault["at_ms"] <= end
        or fault.get("reason") != "post_auth_service_failure"
        or status != 503
    ):
        return baseline, "review"
    if event.get("outcome") == "policy_denied" and (fault or status == 200):
        return True, "policy_denied"
    if event.get("outcome") == "accepted" and fault:
        return False, "service_fault_after_authentication"
    return baseline, "baseline"


def ordinary_form(body):
    try:
        fields = parse_qsl(
            body.decode("ascii"),
            strict_parsing=True,
            max_num_fields=2,
            keep_blank_values=True,
            errors="strict",
        )
    except (ValueError, UnicodeError):
        return False
    return sorted(key for key, _ in fields) == ["log", "pwd"] and all(
        CREDENTIAL_VALUE.fullmatch(value) for _, value in fields
    )


def append_access(path, entry):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, sort_keys=True) + "\n")


def read_php_errors(path):
    decoder = json.JSONDecoder()
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        _, delimiter, payload = line.partition("PHP Warning:  ZT_LOGIN_FAULT ")
        if delimiter:
            value, _ = decoder.raw_decode(payload)
            rows.append(value)
    return rows


def access_only_rows(observed):
    rows = []
    for event in observed:
        stamp = datetime.fromtimestamp(event["start_ms"] / 1000, tz=UTC)
        time_field = stamp.strftime("%d/%b/%Y:%H:%M:%S %z")
        rows.append(
            f'127.0.0.1 - - [{time_field}] "POST {TARGET} HTTP/1.1" '
            f'{event["status"]} {event["size"]} "-" "{USER_AGENT}"'
        )
    return rows


def capture_logins(site, port, bridge, submissions):
    """Send only fixture credentials through the local gateway and retain trusted IDs."""
    base = f"http://127.0.0.1:{port}"
    access_path = site.parent / "zt-login-access.jsonl"
    fault = ""

    class Gateway(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != TARGET or not self.headers.get("content-length", "").isdigit():
                self.send_error(400)
                return
            length = int(self.headers["content-length"])
            if not 0 < length <= 2048:
                self.send_error(400)
                return
            request_id = uuid4().hex
            body = self.rfile.read(length)
            start = ms()
            with httpx.Client(base_url=base, timeout=8, trust_env=False) as client:
                response = client.post(
                    TARGET,
                    content=body,
                    headers={
                        "content-type": "application/x-www-form-urlencoded",
                        "user-agent": USER_AGENT,
                        "x-request-id": request_id,
                        "x-fixture-bridge": bridge,
                        "x-fixture-fault": fault,
                    },
                )
            append_access(
                access_path,
                {
                    "request_id": request_id,
                    "start_ms": start,
                    "end_ms": ms(),
                    "route": TARGET,
                    "method": "POST",
                    "ordinary_form": ordinary_form(body),
                    "status": response.status_code,
                    "size": len(response.content),
                },
            )
            self.send_response(response.status_code)
            self.send_header("X-Request-ID", request_id)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    observed = {}
    with HTTPServer(("127.0.0.1", 0), Gateway) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{server.server_port}", timeout=10, trust_env=False
            ) as client:
                for name, actor, password, fault, status in submissions:
                    response = client.post(
                        TARGET,
                        data={"log": actor, "pwd": password},
                        headers={
                            "X-Request-ID": "0" * 32,
                            "X-Fixture-Fault": "before",
                            "X-Fixture-Bridge": "untrusted",
                        },
                    )
                    request_id = response.headers.get("X-Request-ID")
                    if response.status_code != status or not request_id or request_id == "0" * 32:
                        raise RuntimeError(
                            f"fixture outcome or request-ID mismatch for {name}: {response.status_code}"
                        )
                    observed[name] = request_id
        finally:
            server.shutdown()
            thread.join(10)
    return observed


def exercise(site, port, admin, restricted, bridge, *, delivery_check=None):
    access_path = site.parent / "zt-login-access.jsonl"
    cases = {**CASES, "service_fault_before_auth": FAULT_WITHOUT_AUTH}
    credentials = {
        "admin": ("fixture_admin", admin),
        "restricted": ("fixture_restricted", restricted),
        "typo": ("fixture_admin", token_hex(16)),
    }
    observed = capture_logins(
        site,
        port,
        bridge,
        (
            (name, *credentials[kind], fault, status)
            for name, (kind, fault, status, _) in cases.items()
        ),
    )
    access = events_by_id(
        json.loads(line) for line in access_path.read_text(encoding="utf-8").splitlines()
    )
    auth = events_by_id(
        json.loads(line)
        for line in (site.parent / "zt-login-auth.jsonl").read_text(encoding="utf-8").splitlines()
    )
    errors = events_by_id(read_php_errors(site.parent / "zt-login-php-error.log"))
    if (
        len(set(observed.values())) != len(cases)
        or set(access) != set(observed.values())
        or set(auth)
        != {key for case, key in observed.items() if case != "service_fault_before_auth"}
        or set(errors) != {key for case, key in observed.items() if cases[case][1]}
        or any(len(rows) != 1 for index in (access, auth, errors) for rows in index.values())
    ):
        raise RuntimeError("fixture log correlation did not preserve per-request cardinality")
    delivery = delivery_check(site.parent, observed) if delivery_check is not None else None
    entries = [access[key][0] for key in observed.values()]
    rows = access_only_rows(entries)
    model, _ = frozen_model()
    source = sha256("\n".join(rows).encode()).hexdigest()
    candidates = [p["after"] for p in forecast(model, WebResidualRefinement(model), rows, source)]
    variants = {"frozen_detector": candidates, "status_only": [x["status"] == 503 for x in entries]}
    results, comparisons = {}, {}
    for variant, decisions in variants.items():
        before, after = counts(), counts()
        lost = added = 0
        for (case, key), entry, prior in zip(observed.items(), entries, decisions, strict=True):
            if type(prior) is not bool:
                raise RuntimeError("frozen detector could not score the live access observation")
            final, reason = correlate(entry, auth[key], errors[key], prior)
            truth = cases[case][3]
            if truth is not None:
                record(before, truth, prior)
                record(after, truth, final)
                lost += truth and prior and not final
                added += not truth and not prior and final
            results.setdefault(
                case,
                {
                    "status": entry["status"],
                    "auth": auth[key][0]["outcome"] if auth[key] else None,
                    "server_error": errors[key][0]["reason"] if errors[key] else None,
                    "decision_reason": reason,
                    "threat_label": truth,
                },
            )[variant] = {"before": prior, "after": final}
        comparisons[variant] = {
            "before": metrics(before),
            "after": metrics(after),
            "lost_existing_detections": lost,
            "new_false_positives": added,
        }
    if any(
        x["lost_existing_detections"] or x["new_false_positives"] for x in comparisons.values()
    ) or {case: data["decision_reason"] for case, data in results.items()} != {
        "normal_login": "baseline",
        "normal_login_post_auth_fault": "service_fault_after_authentication",
        "normal_typo": "baseline",
        "restricted_login": "policy_denied",
        "restricted_login_post_auth_fault": "policy_denied",
        "service_fault_before_auth": "review",
    }:
        raise RuntimeError("evidence decision or no-regression check failed")
    return {
        "cases": results,
        "comparisons": comparisons,
        "trusted_request_ids": len(observed),
        **({"analysis_delivery": delivery} if delivery is not None else {}),
    }


def run_fixture(
    package, helper, xampp, *, delivery_check=None, local_exercise=None, setup_extra=None
):
    if fingerprint(helper) != HELPER_SHA:
        raise ValueError("unexpected fixture helper")
    runner = fixture_helper(helper)
    restricted, bridge = token_hex(24), token_hex(32)
    os.environ.update(ZT_LOGIN_RESTRICTED=restricted, ZT_LOGIN_BRIDGE=bridge)
    site = None

    def setup(path):
        nonlocal site
        site = path
        (site / "zt-login.php").write_bytes(PLUGIN.read_bytes())
        runner.PLUGIN += "\nrequire dirname(__DIR__, 2).'/zt-login.php';\n"
        if setup_extra is not None:
            setup_extra(site)

    report = runner.collect(
        package,
        xampp,
        "twentytwentythree",
        setup_site=setup,
        admin_visit=lambda port, secret: (
            local_exercise(site, port, bridge)
            if local_exercise
            else exercise(
                site,
                port,
                secret,
                restricted,
                bridge,
                delivery_check=delivery_check,
            )
        ),
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "helper", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--xampp", type=Path, default=Path("C:/xampp"))
    args = parser.parse_args()
    report = run_fixture(args.package, args.helper, args.xampp)
    write(
        args.output,
        {
            **report,
            "scope": "disposable local WordPress, offline login threat review",
            "wordpress": "6.6.1",
            "package_sha256": fingerprint(args.package),
            "fixture_helper_sha256": HELPER_SHA,
            "plugin_sha256": fingerprint(PLUGIN),
            "runner_sha256": fingerprint(Path(__file__)),
            "paid_calls": 0,
            "historical_requests_replayed": 0,
        },
    )


if __name__ == "__main__":
    main()
