from urllib.parse import urlencode

from scripts.evaluate_wp_legacy_empty_statistics import body_signatures, minimal_stats_request

PATH = "/wp-admin/admin-ajax.php"
FIELDS = (("action", "refDetails"), ("requests", '{"refUrl":""}'))


def request(fields=FIELDS, path=PATH):
    return path + "?" + urlencode(fields)


def test_legacy_empty_statistics_requires_exactly_two_known_fields():
    assert minimal_stats_request("GET", request(), None)
    assert not minimal_stats_request("GET", request((*FIELDS, ("unexpected", "value"))), None)
    assert not minimal_stats_request("GET", request((*FIELDS, FIELDS[0])), None)
    assert not minimal_stats_request("GET", request((FIELDS[0], ("requests", '{"refUrl":"local"}'))), None)
    assert not minimal_stats_request("GET", request(path="/different" + PATH), None)
    assert not minimal_stats_request("GET", request(), "body")
    assert not minimal_stats_request("POST", request(), None)


def test_receipt_normalization_ignores_only_whitespace_between_tags():
    original = "<table>\n<tbody>\n</tbody>\n</table>"
    compact = "<table><tbody></tbody></table>"
    assert body_signatures(original)[0] != body_signatures(compact)[0]
    assert body_signatures(original)[1] == body_signatures(compact)[1]
    assert body_signatures("<table><tbody>new row</tbody></table>")[1] != body_signatures(compact)[1]
