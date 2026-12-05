from urllib.parse import urlsplit

import pytest

from scripts.compare_wp_corroborated_precision import candidate_changes, legacy_changes
from scripts.evaluate_wp_owned_navigation_fixed import asset_read, profile_read
from scripts.evaluate_wp_public_contracts_fixed import simple_p, usable_target


def test_profile_requires_owned_screen_markup_and_exact_read_route():
    page = (
        '<!doctype html><html><head><link href="/wp-admin/css/common.css">'
        '<script src="/wp-includes/js/core.js"></script></head>'
        '<body class="wp-admin profile-php"><main id="wpwrap"><nav id="adminmenu"></nav>'
        '<div id="wpcontent"><div id="wpbody-content"></div></div></main></body></html>'
    ) + " " * 500
    assert profile_read("/wp-admin/profile.php", "200", page)
    assert not profile_read("/wp-admin/profile.php?mode=other", "200", page)
    assert not profile_read("/wp-admin/profile.php", "302", page)
    assert not profile_read("/wp-admin/profile.php", "200", page.replace("profile-php", "dashboard"))
    assert not profile_read("/wp-admin/profile.php", "200", page.replace('id="adminmenu"', 'class="adminmenu"'))


def test_static_reads_need_publisher_path_and_bounded_query():
    core = {"/wp-includes/fonts/dashicons.woff2": "a" * 64}
    asset = "/wp-content/plugins/reference/static/test.js"
    packages = {asset: {"1.2.3": {"b" * 64}}}
    assert asset_read(urlsplit(asset + "?ver=1.2.3"), "200", None, core, packages) == "versioned_package_static"
    assert asset_read(urlsplit(asset), "304", None, core, packages) == "unversioned_package_static"
    assert asset_read(urlsplit(asset + "?ver=1.2.4"), "200", "", core, packages) is None
    assert asset_read(urlsplit(asset + "?ver=1.2.3&mode=other"), "200", "", core, packages) is None
    assert asset_read(urlsplit(asset + "?ver=1.2.3"), "200", "different", core, packages) is None
    assert asset_read(urlsplit(asset), "404", "", core, packages) is None
    assert asset_read(urlsplit(asset + "/unknown.js"), "200", "", core, packages) is None
    assert asset_read(urlsplit(next(iter(core))), "200", "", core, packages) == "core_package_static"


def test_home_and_target_checks_reject_ambiguous_inputs():
    assert simple_p("p=public-library")
    assert not simple_p("p=public&p=library")
    assert not simple_p("p=public&action=other")
    assert not simple_p("p=123")
    assert usable_target("/wp-admin/../profile.php") is None
    assert usable_target("//example.invalid/wp-admin/profile.php") is None
    assert usable_target("/wp-admin/profile.php#mark") is None


def test_union_protects_existing_decision_rows():
    assert candidate_changes([[1, True, "evidence"]], {1: True, 2: True}, {2}) == {1}
    assert legacy_changes([[1, False, True, "normal"]], [[1, True, False, "normal"]]) == {1}
    with pytest.raises(ValueError, match="protected"):
        candidate_changes([[2, True, "evidence"]], {1: True, 2: True}, {2})
    with pytest.raises(ValueError, match="protected"):
        candidate_changes([[1, True, "evidence"], [1, True, "evidence"]], {1:True}, set())
    with pytest.raises(ValueError, match="anchor"):
        legacy_changes([[1, False, True, "normal"]], [[2, True, False, "normal"]])
