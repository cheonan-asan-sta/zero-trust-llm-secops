"""Review a fixed WordPress benchmark with an independently observed empty statistics receipt."""

import argparse
import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from scripts.compare_wp_temporal_corrections import PARTITION_SHA
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_wp_response_disclosure import labels, measured, publisher_digest, workbook

PRIOR = "7fdc91787043c7e141bfeb7ac910c8533d75beba2d49a699d8a45ca786ec9574"
PROTECTED = "cf3db9391ca42d3460a37b5ae393e0ec91c8961b4d0083f4442e384cf2776806"
CORE = "3757aa0f30e5e6f9952bcd08ca02c82f15b5fd25fb0cc6f9a8bc437af5a8f09f"
RELEASES = {
    "4.9": "a90cced899b455ead9d7de54ff1a0891dc586ebd9b187953e615834a8dc36e1a",
    "5.9": "6ec84df694302590e12fb721e12cabeed17a67bce1437753d25e0228836f4336",
}
WRONG_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
BETWEEN_TAGS = re.compile(rb">[\x09\x0a\x0d\x20]+<")
MINIMAL_FIELDS = {("action", "refDetails"), ("requests", '{"refUrl":""}')}


def receipt_signature(path, version):
    receipt = read(path)
    facts = receipt["local_result"]
    if (receipt["plugin_version"] != version or receipt["plugin_archive_sha256"] != RELEASES[version]
            or receipt["wordpress_core_sha256"] != CORE or receipt["php_version"] != "7.4.33"
            or receipt["method_exercised"] != "POST" or receipt["provider_calls"] != 0
            or receipt["requests_replayed"] != 0 or facts["authorized_status"] != 200
            or facts["guest_status"] == 200 or facts["authorized_empty_table"] is not True
            or facts["guest_returned_table"] is not False):
        raise ValueError("owned normal statistics receipt did not satisfy its controls")
    signatures = (facts["authorized_body_sha256"], facts["authorized_markup_sha256"])
    if not all(re.fullmatch("[0-9a-f]{64}", value) for value in signatures):
        raise ValueError("invalid statistics receipt digest")
    return signatures


def body_signatures(reply):
    raw = reply.encode("utf-8")
    compact = BETWEEN_TAGS.sub(b"><", raw.strip())
    return hashlib.sha256(raw).hexdigest(), hashlib.sha256(compact).hexdigest()


def minimal_stats_request(method, request, body):
    if (method != "GET" or body not in ("", None) or not isinstance(request, str)
            or not 1 <= len(request) <= 512 or any(not 32 < ord(char) < 127 for char in request)
            or WRONG_ESCAPE.search(request)):
        return False
    try:
        parsed = urlsplit(request)
        if (parsed.scheme or parsed.netloc or parsed.fragment
                or parsed.path != "/wp-admin/admin-ajax.php"):
            return False
        fields = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                           errors="strict", max_num_fields=2)
    except (ValueError, UnicodeError):
        return False
    return len(fields) == 2 and set(fields) == MINIMAL_FIELDS


def holdout(partitions, previous, protected):
    if (fingerprint(partitions) != PARTITION_SHA or fingerprint(previous) != PRIOR
            or fingerprint(protected) != PROTECTED):
        raise ValueError("fixed benchmark documents differ")
    rows = read(previous)
    expected = read(partitions)["partitions"]["evaluation"]
    selected = set(read(protected)["preserved"])
    if (len(expected) != 27244 or len(selected) != 31 or not selected <= set(expected)
            or [row[0] for row in rows] != expected
            or any(current is not True for i, _, current, _ in rows if i in selected)):
        raise ValueError("unexpected fixed population or previously protected alerts")
    return rows, selected


def capture(source, partitions, previous, protected, release49, release59, output):
    signature49 = receipt_signature(release49, "4.9")
    if signature49 != receipt_signature(release59, "5.9"):
        raise ValueError("owned release responses disagree")
    source_sha = publisher_digest(source)
    existing, excluded = holdout(partitions, previous, protected)
    reach = {i for i, _, current, _ in existing if current is True and i not in excluded}
    recognized = set()
    raw_matches = set()
    inspected_empty_inputs = 0
    with workbook(source) as book:
        rows = book.iter_rows(values_only=True, max_col=25)
        header = next(rows)
        fields = [header.index(field) for field in ("request_line_method", "request_line_url", "request_body",
                                                     "response_status", "response_body")]
        for i, row in enumerate(rows, 1):
            if i not in reach:
                continue
            method, target, body, status, reply = (row[index] for index in fields)
            if str(status) != "200" or not minimal_stats_request(method, target, body):
                continue
            inspected_empty_inputs += 1
            if not isinstance(reply, str) or not 1 <= len(reply) <= 400:
                continue
            raw, canonical = body_signatures(reply)
            if raw == signature49[0]:
                raw_matches.add(i)
            if canonical == signature49[1]:
                recognized.add(i)
    candidate = [[i, before, False if i in recognized else before, group]
                 for i, _, before, group in existing]
    output.mkdir(parents=True, exist_ok=False)
    write(output/"plan.json", {
        "source_sha256":source_sha,"partition_sha256":PARTITION_SHA,"baseline_sha256":PRIOR,
        "protected_input_sha256":PROTECTED,"runner_sha256":fingerprint(Path(__file__)),
        "official_legacy_receipts_sha256":[fingerprint(release49),fingerprint(release59)],
        "literal_response_matches":len(raw_matches),"canonical_response_matches":len(recognized),
        "strict_request_observations":inspected_empty_inputs,"target_labels_opened":False,
        "requests_replayed":0,"provider_calls":0,
    })
    write(output/"predictions.json",candidate)
    write(output/"seal.json",{name:fingerprint(output/(name+".json")) for name in ("plan","predictions")})


def score(source, partitions, previous, protected, output):
    existing, protected_ordinals = holdout(partitions,previous,protected)
    plan = read(output/"plan.json")
    seal = read(output/"seal.json")
    if (publisher_digest(source)!=plan["source_sha256"] or fingerprint(Path(__file__))!=plan["runner_sha256"]
            or any(fingerprint(output/(key+".json"))!=sha for key,sha in seal.items())
            or plan["target_labels_opened"]):
        raise ValueError("source or capture seal is inconsistent")
    candidate = read(output/"predictions.json")
    for (i, _, old, group), (j, before, after, key) in zip(existing,candidate,strict=True):
        if (i,old,group)!=(j,before,key) or i in protected_ordinals and before is not after:
            raise ValueError("candidate differs from the frozen row or protected scope")
    target = labels(source,{row[0] for row in candidate})
    result = measured((target[i],before,after,group) for i,before,after,group in candidate)
    write(output/"report.json",{"scores":result,"rows_compared":len(candidate),
                              "protected_alerts_preserved":len(protected_ordinals),
                              "provider_calls":0,"requests_replayed":0})
    print(result["transitions"])


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest="stage",required=True)
    for name, parameters in (
        ("capture",("source","partitions","previous","protected","release49","release59","output")),
        ("score",("source","partitions","previous","protected","output")),
    ):
        parser=sub.add_parser(name)
        for parameter in parameters:
            parser.add_argument(parameter,type=Path)
    args=vars(cli.parse_args())
    task={"capture":capture,"score":score}[args.pop("stage")]
    task(**args)
