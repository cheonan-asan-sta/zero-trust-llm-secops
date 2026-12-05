from scripts.evaluate_wp_response_disclosure import measured
from scripts.f1_lab.web_response_disclosure import inspection_fields, response_signals

ROUTE = "/wp-content/plugins/lab/diagnostics.php"
ACCOUNT_ROWS = (
    "sampleowner:x:0:0:Fixture:/home/sampleowner:/bin/false",
    "sampleworker:x:1001:1001:Fixture:/home/sampleworker:/bin/false",
)
CONFIG_TABLE = (
    "<html><table><tr><td>System</td><td>Fixture</td></tr>"
    "<tr><td>Build Date</td><td>Fixture date</td></tr>"
    "<tr><td>Server API</td><td>Fixture SAPI</td></tr>"
    "<tr><td>PHP Version</td><td>Fixture version</td></tr>"
    "<tr><td>Loaded Configuration File</td><td>/srv/fixture/php.ini</td></tr></table></html>"
)


def test_response_configuration_requires_structural_fields_and_matching_route():
    assert "runtime_configuration_table" in inspection_fields(("GET", ROUTE, None, "200", CONFIG_TABLE))
    assert not inspection_fields(("GET", ROUTE, None, "404", CONFIG_TABLE))
    assert not inspection_fields(("GET", "/articles/diagnostics.php", None, "200", CONFIG_TABLE))
    assert not inspection_fields(("GET", ROUTE, "present", "200", CONFIG_TABLE))
    assert "runtime_configuration_table" not in response_signals(
        "<html><template>" + CONFIG_TABLE + "</template></html>"
    )


def test_account_blocks_require_complete_records():
    accounts = "\n".join(ACCOUNT_ROWS)
    assert "structured_system_accounts" in response_signals(accounts)
    assert "structured_system_accounts" in response_signals("<pre>" + accounts + "</pre>")
    assert "structured_system_accounts" not in response_signals(ACCOUNT_ROWS[0])
    assert "structured_system_accounts" not in response_signals("<pre>" + accounts + "<span>note</span></pre>")


def test_only_standalone_identity_output_is_promotion_evidence():
    identity = "uid=1234(fixture) gid=1234(fixture) groups=1234(fixture)"
    assert "structured_process_identity" in response_signals(identity)
    wrapped = response_signals("<pre>" + identity + "</pre>")
    assert "observation_wrapped_process_identity" in wrapped
    assert "structured_process_identity" not in wrapped


def test_literal_file_inventory_requires_internal_names_and_distinct_metadata():
    html = (
        "<html><table><tr><th>Name</th><th>Size</th><th>Mode</th></tr>"
        "<tr><td>wp-settings.php</td><td>8 KB</td><td>-rw-r-----</td></tr>"
        "<tr><td>wp-load.php</td><td>4 KB</td><td>-rw-r-----</td></tr></table></html>"
    )
    assert "internal_filesystem_table" in response_signals(html)
    assert "internal_filesystem_table" not in response_signals(
        html.replace("wp-load.php", "public.txt")
    )
    assert "internal_filesystem_table" not in response_signals(
        html.replace("<td>8 KB</td>", "").replace("<td>4 KB</td>", "")
    )


def test_new_alert_from_an_undecided_normal_row_is_counted():
    cases = [("normal", None, True, "normal"), ("xss", False, True, "threat")]
    # Use the smaller synthetic population while testing the scoring transition.
    from unittest.mock import patch
    with patch("scripts.evaluate_wp_response_disclosure.POPULATIONS", {"wordpress": (1, 1)}):
        result = measured(cases)
    assert result["transitions"]["new_false_positives"] == 1
    assert result["transitions"]["recovered_threats"] == 1
    assert result["rows"]["baseline"]["fp"] == result["rows"]["candidate"]["fp"] == 1
