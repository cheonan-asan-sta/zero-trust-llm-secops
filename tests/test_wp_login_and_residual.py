from scripts.evaluate_wp_login_and_residual import DENIED_ROUTES, FORM_VISIT, LOGIN, capture_site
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
