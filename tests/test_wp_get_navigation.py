from scripts.evaluate_wp_get_navigation import EXACT, SLASH, TARGET, capture_site
from tests.test_wp_public_read_history import SITE, line


def test_prior_same_browser_and_observed_navigation_support_only_404():
    path = "/public-notice"
    history = [line(1, "/"), line(2, path), line(3, path)]
    alerts = [
        line(5, path, status=404),
        line(5, path + "/", status=404),
        line(5, path, status=403),
        line(5, path, status=404, browser="Mozilla/5.1"),
        line(5, path, status=404).replace(
            "https://example.invalid/", "https://example.invalid:8443/"
        ),
        line(5, path, status=404).replace(
            "https://example.invalid/", "https://example.invalid/other"
        ),
        line(5, "/file.php", status=404),
        line(5, path + "?mode=info", status=404),
        line(2, path, status=404),
        line(5, "/account", status=404),
    ]
    flags = capture_site(
        SITE,
        [
            (0, alerts, bytes([2] * len(alerts))),
            (1, history, bytes([1] * len(history))),
        ],
    )
    assert list(flags[0]) == [
        TARGET | EXACT,
        TARGET | SLASH,
        TARGET,
        TARGET,
        TARGET,
        TARGET,
        0,
        0,
        TARGET,
        TARGET,
    ]


def test_alerted_successes_and_duplicate_timestamps_do_not_corroborate():
    path = "/public-notice"
    rows = [line(1, "/"), line(2, path), line(2, path), line(3, path), line(4, path, status=404)]
    assert capture_site(SITE, [(0, rows, bytes([1, 1, 1, 2, 2]))])[0][-1] == TARGET
