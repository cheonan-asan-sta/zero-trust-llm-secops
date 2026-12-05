from unittest.mock import Mock

import pytest

from scripts.local_keycloak_dashboard_recovery import replace_monitor_snapshot


def test_monitor_snapshot_replaces_after_transient_windows_sharing_conflict():
    conflict = PermissionError("transient sharing conflict")
    conflict.winerror = 32
    staged = Mock()
    staged.replace.side_effect = [conflict, None]

    replace_monitor_snapshot(staged, "snapshot.json")

    assert staged.replace.call_count == 2


def test_monitor_snapshot_reports_other_permission_errors():
    staged = Mock()
    staged.replace.side_effect = PermissionError("missing access")

    with pytest.raises(PermissionError, match="missing access"):
        replace_monitor_snapshot(staged, "snapshot.json")

    staged.replace.assert_called_once_with("snapshot.json")
