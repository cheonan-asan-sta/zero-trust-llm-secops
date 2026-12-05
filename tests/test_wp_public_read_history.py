from scripts.evaluate_wp_public_read_history import proposals

SITE = "example.invalid"
BROWSER = "Mozilla/5.0"
PATH = "/public-notice/"


def line(second, path=PATH, *, status=200, method="GET", browser=BROWSER):
    return (
        f'192.0.2.7 - - [10/Apr/2025:07:20:{second:02} +0000] "{method} {path} HTTP/1.1" '
        f'{status} 123 "https://example.invalid/" "{browser}"'
    )


def test_permalink_recovers_only_alerts_with_two_earlier_successes_for_same_browser():
    rows = [
        line(1),
        line(3, status=404),
        line(4),
        line(6, status=503),
        line(7, status=404, browser="Mozilla/5.1"),
    ]
    assert proposals(rows, bytes([1, 2, 1, 2, 2]), SITE, {}, {}) == bytes([0, 0, 0, 3, 0])


def test_unknown_php_post_and_access_denials_keep_existing_alerts():
    rows = [
        line(1, "/wp-login.php"),
        line(2, "/wp-login.php", status=404),
        line(1, "/"),
        line(3, "/", method="POST", status=503),
        line(4, "/", status=403),
        line(5, "/", status=503),
    ]
    assert proposals(rows, bytes([1, 2, 1, 2, 2, 2]), SITE, {}, {}) == bytes([0, 0, 0, 0, 0, 2])


def test_published_asset_needs_origin_and_a_browser_and_an_existing_alert():
    css = "/wp-includes/css/example.css"
    catalog = {css: "a" * 64}
    regular = line(1, css)
    external = regular.replace("https://example.invalid/", "https://outside.invalid/")
    scanner = line(2, css, browser="nmap")
    rows = [regular, external, scanner, regular]
    assert proposals(rows, bytes([2, 2, 2, 1]), SITE, catalog, {}) == bytes([1, 0, 0, 0])
