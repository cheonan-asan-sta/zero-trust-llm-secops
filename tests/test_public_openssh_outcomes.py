import pytest

from scripts.evaluate_public_openssh_outcomes import observed_outcome


@pytest.mark.parametrize(
    ("service", "message", "expected"),
    [
        ("sshd", "Accepted publickey for sample from 192.0.2.9 port 40000 ssh2", "auth_success"),
        ("sshd", "Failed password for invalid user  sample from 192.0.2.9 port 40000", "auth_failure"),
        ("sshd", "Failed none for invalid user sample from 192.0.2.9 port 40000", "auth_negotiation"),
        ("sshd", "input_userauth_request: invalid user  sample [preauth]", "identity_unrecognized"),
        ("sshd", "Connection closed by 192.0.2.9 [preauth]", "preauth_end"),
        ("sshd", "message repeated 3 times: [ Failed password for sample from 192.0.2.9]", "failure_summary"),
        ("sshd", "Received disconnect from 192.0.2.9: 11: Auth fail [preauth]", "preauth_end"),
        ("sshd", "session opened for user sample by (uid=0)", "other"),
        ("sshd", "pam_unix(sshd:session): session opened for user sample by (uid=0)", "session_open"),
        ("sshd(pam_unix)", "session opened for user sample by (uid=0)", "session_open"),
        ("sshd(pam_unix)", "session closed for user sample", "session_close"),
        ("sshd(pam_unix)", "check pass; user unknown", "identity_unrecognized"),
        ("su(pam_unix)", "session opened for user sample by (uid=0)", "unparsed"),
        ("other", "sshd[309]: Failed password for sample from 192.0.2.9 port 40000", "unparsed"),
    ],
)
def test_ssh_outcomes_preserve_only_what_the_service_observed(service, message, expected):
    assert observed_outcome(f"Jan  7 14:03:10 samplehost {service}[42]: {message}") == expected
