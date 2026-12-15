from scripts.evaluate_wp_php_get_history import EXACT, NAVIGATION, PUBLIC, TARGET, capture_site
from tests.test_wp_public_read_history import SITE, line


def test_php_history_joins_rotated_logs_and_keeps_unknown_routes_flagged():
    source = "/example.php"
    public = "/index.php"
    rows = [
        line(8, source, status=404),
        line(8, public, status=404),
        line(8, public, status=403),
        line(8, public, status=404, browser="Mozilla/5.1"),
        line(2, source, status=404),
    ]
    history = [line(2, "/"), line(3, source), line(4, source), line(5, public), line(6, public)]
    flags = capture_site(SITE, [(0, rows, bytes([2] * 5)), (1, history, bytes([1] * 5))], {})
    assert list(flags[0]) == [
        TARGET | EXACT | NAVIGATION,
        TARGET | EXACT | NAVIGATION | PUBLIC,
        TARGET,
        TARGET,
        TARGET,
    ]
