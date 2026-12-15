from collections import Counter

from scripts.audit_wp_public_evidence_capacity import max_detected, replay
from scripts.evaluate_wp_login_and_residual import DENIED_ROUTES, FORM_VISIT, LOGIN, capture_site
from scripts.evaluate_wp_public_review import preserve_alert
from tests.test_wp_public_read_history import SITE, line


def test_login_form_is_diagnostic_and_does_not_clear_failure():
    form = "/wp-login.php"
    rows = [
        line(2, form),
        line(4, form, method="POST", status=503).replace(
            "https://example.invalid/", "https://example.invalid/wp-login.php"
        ),
        line(4, form, method="POST", status=503, browser="Mozilla/5.1"),
    ]
    assert list(capture_site(SITE, [(0, rows, bytes([1, 2, 2]))])[0]) == [
        0,
        LOGIN | FORM_VISIT,
        LOGIN,
    ]


def test_distinct_prior_denials_do_not_use_current_timestamp_or_other_browser():
    rows = [
        line(1, "/first", status=404),
        line(2, "/second", status=403),
        line(3, "/third", status=404),
        line(3, "/public"),
        line(4, "/public"),
        line(4, "/public", browser="Mozilla/5.1"),
    ]
    assert list(capture_site(SITE, [(0, rows, bytes([2, 2, 2, 1, 1, 1]))])[0]) == [
        0,
        0,
        0,
        0,
        DENIED_ROUTES,
        0,
    ]


def test_capacity_counts_whole_groups_once_under_false_positive_budget():
    pure, selectable, costly, uncertain = (2, "known"), (1, "one"), (1, "two"), (0, "unknown")
    buckets = {
        pure: Counter({True: 4}), selectable: Counter({True: 5, False: 2}),
        costly: Counter({True: 8, False: 3}), uncertain: Counter({False: 1}),
    }
    assert [max_detected(buckets, budget) for budget in range(6)] == [4, 4, 9, 12, 12, 17]
    baseline, candidate, changes, _ = replay(buckets, {selectable})
    assert (baseline["tp"], baseline["fp"]) == (4, 1)
    assert (candidate["tp"], candidate["fp"]) == (9, 3)
    assert changes == {
        "extra_threats_found": 5, "new_false_positives": 2,
        "lost_detections": 0, "applicable_development_groups": 1,
    }
    _, cleared, _, clearance = replay(buckets, {selectable}, {pure})
    assert (cleared["tp"], cleared["fn"]) == (5, 12)
    assert clearance == {"removed_unmatched_alerts": 0, "lost_detections": 4}


def test_alert_refinement_preserves_unknown_and_unrepresented_reads():
    assert preserve_alert(None, 0, False, 99, "GET") is None
    assert preserve_alert(False, .99, True, 0, "GET") is False
    assert preserve_alert(True, .1, False, 0, "GET") is True
    assert preserve_alert(True, .1, False, 0, "HEAD") is True
    assert preserve_alert(True, .1, False, 1, "GET") is False
    assert preserve_alert(True, .1, False, 0, "POST") is False
    assert preserve_alert(True, .1, True, 1, "POST") is True
    assert preserve_alert(True, .5, False, 1, "POST") is True
