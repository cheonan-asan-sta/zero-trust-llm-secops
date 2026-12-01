"""Measure how OpenSSH logs preserve authentication outcome and connection context."""

import argparse
import csv
import hashlib
import io
import json
import re
from collections import Counter
from pathlib import Path

from scripts.f1_lab.raw_observations import SYSLOG, raw_features

SOURCE_SHA256 = "16da02f37eb00cec9ec65c4d71175897be45b266aa7d6e01b26186678e2288b8"
TEMPLATE_LABELS_SHA256 = "c2d0f5f538125fed320486fed4f7256ce84ecf0d1174f93cbc2cdb1e5a4c183d"
SAMPLE_SIZE = 2000
SSH_SERVICE = re.compile(r"\S+ (?P<service>sshd(?:\(pam_unix\))?)\[\d+\]: (?P<message>.*)")
AUTH_METHOD = r"(?:password|publickey|keyboard-interactive(?:/pam)?|hostbased)"

OUTCOME_PATTERNS = {
    "auth_success": re.compile(rf"Accepted {AUTH_METHOD} for \S+ from \S+ port \d+\b"),
    "auth_failure": re.compile(
        rf"Failed {AUTH_METHOD} for (?:invalid user[ \t]+)?\S+ from \S+ port \d+\b"
        r"|(?:pam_unix\(sshd:auth\): )?authentication failure;"
    ),
    "auth_negotiation": re.compile(r"Failed none for (?:invalid user[ \t]+)?\S+ from \S+ port \d+\b"),
    "identity_unrecognized": re.compile(
        r"Invalid user[ \t]+\S+ from \S+"
        r"|input_userauth_request: invalid user[ \t]+\S+"
        r"|pam_unix\(sshd:auth\): check pass; user unknown\b"
    ),
    "retry_limit": re.compile(
        r"Disconnecting: Too many authentication failures for \S+"
        r"|PAM service\(sshd\) ignoring max retries;"
    ),
    "failure_summary": re.compile(
        r"message repeated \d+ times: \[\s*Failed \w+ "
        r"|PAM \d+ more authentication failures?;"
    ),
    "session_open": re.compile(r"pam_unix\(sshd:session\): session opened for user \S+"),
    "session_close": re.compile(r"pam_unix\(sshd:session\): session closed for user \S+"),
    "preauth_end": re.compile(
        r"(?:Connection closed by |(?:error: )?Received disconnect from |fatal: Write failed: )"
        r".* \[preauth\]$|Did not receive identification string from \S+"
    ),
    "connection_end": re.compile(r"(?:Received disconnect from |Connection closed by )\S+"),
    "host_lookup_warning": re.compile(r"reverse mapping checking getaddrinfo for "),
}
LEGACY_PAM_PATTERNS = {
    "identity_unrecognized": re.compile(r"check pass; user unknown\b"),
    "session_open": re.compile(r"session opened for user \S+"),
    "session_close": re.compile(r"session closed for user \S+"),
}

# These are observation categories derived from the publisher's event templates.
TEMPLATE_CATEGORIES = {
    "E1": "auth_success",
    "E2": "preauth_end",
    "E3": "preauth_end",
    "E4": "retry_limit",
    "E6": "preauth_end",
    "E7": "preauth_end",
    "E8": "auth_negotiation",
    "E9": "auth_failure",
    "E10": "auth_failure",
    "E11": "preauth_end",
    "E12": "identity_unrecognized",
    "E13": "identity_unrecognized",
    "E14": "failure_summary",
    "E15": "failure_summary",
    "E16": "failure_summary",
    "E17": "failure_summary",
    "E18": "retry_limit",
    "E19": "auth_failure",
    "E20": "auth_failure",
    "E21": "identity_unrecognized",
    "E22": "session_close",
    "E23": "session_open",
    "E24": "preauth_end",
    "E25": "preauth_end",
    "E26": "connection_end",
    "E27": "host_lookup_warning",
}
LINUX_SSH_CATEGORIES = {
    "E16": "auth_failure",
    "E17": "auth_failure",
    "E18": "auth_failure",
    "E19": "auth_failure",
    "E27": "identity_unrecognized",
    "E101": "session_close",
    "E102": "session_open",
}
COHORTS = {
    "openssh": (SOURCE_SHA256, TEMPLATE_LABELS_SHA256, TEMPLATE_CATEGORIES),
    "linux": (
        "6d50cefa82380651f910df35fda0995a237a3c788b7b2e3d2d37e51fb9debca9",
        "fcfbc63a1f280a45199448642211ee81adab65e7901521fdbb185ebed1ba692c",
        LINUX_SSH_CATEGORIES,
    ),
}


def observed_outcome(line: str) -> str:
    prefix = SYSLOG.match(line)
    record = SSH_SERVICE.fullmatch(line[prefix.end():]) if prefix else None
    if record is None:
        return "unparsed"
    message = record["message"]
    if record["service"] == "sshd(pam_unix)":
        for kind, pattern in LEGACY_PAM_PATTERNS.items():
            if pattern.match(message):
                return kind
    return next(
        (kind for kind, pattern in OUTCOME_PATTERNS.items() if pattern.match(message)), "other",
    )


def _pinned_text(path: Path, digest: str) -> str:
    with path.open("rb") as stream:
        payload = stream.read(1024 * 1024 + 1)
    if len(payload) > 1024 * 1024 or hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError("File does not match the fixed Loghub-2k source")
    return payload.decode("utf-8")


def _binary_counts(predictions: list[bool], expected: list[bool]) -> dict[str, int]:
    counts = Counter(zip(predictions, expected, strict=True))
    return {
        "true_positive": counts[True, True],
        "false_positive": counts[True, False],
        "false_negative": counts[False, True],
        "true_negative": counts[False, False],
    }


def evaluate(source: Path, template_labels: Path, cohort: str = "openssh") -> dict:
    source_pin, labels_pin, template_categories = COHORTS[cohort]
    rows = _pinned_text(source, source_pin).splitlines()
    if len(rows) != SAMPLE_SIZE:
        raise ValueError("Unexpected Loghub sample size")
    observations = [(observed_outcome(row), raw_features(row)["auth_failure"]) for row in rows]
    labels = list(csv.DictReader(io.StringIO(_pinned_text(template_labels, labels_pin))))
    if [int(label["LineId"]) for label in labels] != list(range(1, SAMPLE_SIZE + 1)):
        raise ValueError("Template rows must align with source rows")
    expected = []
    projections = []
    baseline = []
    unexpected_ssh_outcomes = 0
    for label, (projection, failure) in zip(labels, observations, strict=True):
        ssh_component = cohort == "openssh" or label["Component"] in {"sshd", "sshd(pam_unix)"}
        category = template_categories.get(label["EventId"]) if ssh_component else None
        if category is None:
            if ssh_component:
                raise ValueError("Unclassified publisher OpenSSH template")
            unexpected_ssh_outcomes += projection not in {"unparsed", "other"}
            continue
        expected.append(category)
        projections.append(projection)
        baseline.append(failure)
    misses = Counter(
        (truth, prediction)
        for truth, prediction in zip(expected, projections, strict=True)
        if truth != prediction
    )
    truth_failure = [row == "auth_failure" for row in expected]
    return {
        "schema": "openssh-observation-parsing-1",
        "scope": "authentication_outcome_and_connection_metadata",
        "cohort": cohort,
        "source_sha256": source_pin,
        "template_labels_sha256": labels_pin,
        "raw_rows": len(rows),
        "rows": len(expected),
        "outside_cohort_rows_with_ssh_outcome": unexpected_ssh_outcomes,
        "publisher_template_categories": dict(Counter(expected)),
        "projected_categories": dict(Counter(projections)),
        "category_matches": len(expected) - sum(misses.values()),
        "category_disagreements": [
            {"template_category": truth, "projected_category": prediction, "rows": count}
            for (truth, prediction), count in sorted(misses.items())
        ],
        "generic_failure_observation": _binary_counts(baseline, truth_failure),
        "generic_failure_non_outcome_categories": dict(Counter(
            category
            for category, marked in zip(expected, baseline, strict=True)
            if marked and category != "auth_failure"
        )),
        "sshd_failure_observation": _binary_counts(
            [row == "auth_failure" for row in projections], truth_failure,
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("template_labels", type=Path)
    parser.add_argument("--cohort", choices=COHORTS, default="openssh")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = evaluate(args.source, args.template_labels, args.cohort)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
