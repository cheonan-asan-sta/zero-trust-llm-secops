import pytest

from scripts.run_wordpress_login_evidence import TARGET, correlate, ordinary_form

KEY = "1" * 32
ACCESS = {
    "request_id": KEY,
    "start_ms": 1000,
    "end_ms": 1010,
    "status": 503,
    "route": TARGET,
    "method": "POST",
    "ordinary_form": True,
}
AUTH = {"request_id": KEY, "at_ms": 1003, "outcome": "accepted"}
FAULT = {"request_id": KEY, "at_ms": 1005, "reason": "post_auth_service_failure"}


def test_matching_logs_distinguish_service_failure_from_policy_denial():
    assert correlate(ACCESS, [AUTH], [FAULT], True) == (False, "service_fault_after_authentication")
    denied = {**AUTH, "outcome": "policy_denied"}
    assert correlate(ACCESS, [denied], [FAULT], True) == (True, "policy_denied")
    assert correlate({**ACCESS, "status": 200}, [denied], [], False) == (True, "policy_denied")


@pytest.mark.parametrize(
    ("access", "auth", "faults"),
    [
        (ACCESS, [], [FAULT]),
        (ACCESS, [AUTH, AUTH], [FAULT]),
        (ACCESS, [AUTH], [FAULT, FAULT]),
        (ACCESS, [{**AUTH, "request_id": "2" * 32}], [FAULT]),
        (ACCESS, [AUTH], [{**FAULT, "request_id": "2" * 32}]),
        (ACCESS, [AUTH], [{**FAULT, "at_ms": 999}]),
        (ACCESS, [AUTH], [{**FAULT, "at_ms": 1011}]),
        (ACCESS, [AUTH], [{**FAULT, "at_ms": 1001}]),
        (ACCESS, [{}], [{}]),
        ({**ACCESS, "ordinary_form": False}, [AUTH], [FAULT]),
        ({**ACCESS, "status": 200}, [AUTH], [FAULT]),
    ],
)
def test_ambiguous_join_preserves_the_baseline(access, auth, faults):
    assert correlate(access, auth, faults, True) == (True, "review")


def test_ordinary_form_requires_exact_distinct_fields():
    assert ordinary_form(b"log=fixture_admin&pwd=placeholder")
    assert not ordinary_form(b"log=fixture_admin&log=duplicate")
    assert not ordinary_form(b"log=fixture_admin&pwd=placeholder&extra=value")
