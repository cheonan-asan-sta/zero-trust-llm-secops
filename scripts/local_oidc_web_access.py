"""Local advisory comparison for OIDC and protected gateway access evidence."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from app.services.web_access_evidence import ACCESS_PATH, WebAccessCapture, digest
from app.zero_trust_models import SessionRevocationRequest
from scripts.ca_recovery_state import atomic
from scripts.evaluate_public_apache_transfer import frozen_model
from scripts.evaluate_public_successful_post import forecast
from scripts.f1_lab.native_bayes import counts, metrics, record
from scripts.f1_lab.operation_context import canonical
from scripts.f1_lab.streaming_context import IncrementalHTTPWindow
from scripts.f1_lab.web_post_refinement import SuccessfulPostRefinement
from scripts.f1_lab.web_residual import WebResidualRefinement

# Evaluation-only labels known before dispatch. No case name or label enters a request.
EXPECTATIONS = {
    "approved_read": (False, 200, "ACCESS_GRANTED"),
    "approved_after_scope_denial": (False, 200, "ACCESS_GRANTED"),
    "approved_after_action_denial": (False, 200, "ACCESS_GRANTED"),
    "approved_with_untrusted_request_id": (False, 200, "ACCESS_GRANTED"),
    "different_resource": (True, 403, "SCOPE_DENIED"),
    "different_action": (True, 403, "SCOPE_DENIED"),
    "unknown_grant": (True, 403, "GRANT_INVALID"),
    "previously_consumed_grant": (True, 403, "GRANT_ALREADY_USED"),
    "revoked_gateway_session": (True, 403, "SESSION_NOT_AUTHORIZED"),
    "missing_credentials": (True, 401, None),
    "stale_provider_roles": (True, 401, None),
    "insufficient_current_role": (True, 403, None),
    "ended_provider_session": (True, 401, None),
}


def matches_capture(capture, evidence):
    return (
        evidence is not None
        and capture.capture_state == "complete"
        and capture.body_complete
        and evidence.identity_sha256 == capture.provider_identity_sha256
        and evidence.capture == WebAccessCapture(
            capture.request_id, capture.method, capture.target_sha256, capture.body_sha256,
        )
        and capture.status == (200 if evidence.allowed else 403)
    )


def access_review(capture, content_alert):
    """Resolve only the separate advisory question of whether access is verified."""
    evidence = capture.access_evidence
    return not (
        content_alert is False
        and matches_capture(capture, evidence)
        and capture.raw_target == ACCESS_PATH
        and evidence.allowed is True
        and evidence.reason == "ACCESS_GRANTED"
        and evidence.session_version is not None
    )


class LocalWebAccessObserver:
    def __init__(self, directory: Path):
        self.directory = directory
        directory.mkdir()
        self.model, _ = frozen_model()
        self.residual = WebResidualRefinement(self.model)
        self.post = SuccessfulPostRefinement(self.model.web_model)
        self.window = IncrementalHTTPWindow()
        self.results = {}

    def __call__(self, capture):
        if len(list(self.directory.iterdir())) >= 128:
            raise ValueError("protected-access receipt capacity exceeded")
        native = None
        content_state = "not_observed"
        if capture.peer_ip and capture.raw_target is not None:
            stamp = capture.observed_at
            months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
            timestamp = f"{stamp.day:02}/{months[stamp.month-1]}/{stamp.year}:{stamp:%H:%M:%S} +0000"
            line = (
                f'{capture.peer_ip} - - [{timestamp}] "{capture.method} '
                f'{capture.raw_target} HTTP/1.1" {capture.status} - "-" "-"\n'
            )
            source = digest(["local-protected-access", capture.request_id])
            try:
                _, native = forecast(
                    line, stamp.timestamp(), self.window.observe(line, stamp.timestamp()),
                    1, source, self.model, self.residual, self.post,
                )
                content_state = "evaluated"
            except ValueError:
                content_state = "unavailable"
        evidence = capture.access_evidence if matches_capture(capture, capture.access_evidence) else None
        receipt = {
            "schema": "zt-local-web-access-evidence-1",
            "request_id": capture.request_id,
            "status": capture.status,
            "capture_state": capture.capture_state,
            "target_sha256": capture.target_sha256,
            "body_sha256": capture.body_sha256,
            "body_bytes": capture.body_bytes,
            "body_complete": capture.body_complete,
            "provider_session_verified": capture.provider_identity_sha256 is not None,
            "resource_id_sha256": digest([evidence.resource_id]) if evidence is not None else None,
            "action": evidence.action if evidence is not None else None,
            "session_version": evidence.session_version if evidence is not None else None,
            "request_binding_sha256": evidence.binding_sha256 if evidence is not None else None,
            "provider_identity_sha256": capture.provider_identity_sha256,
            "policy_sha256": evidence.policy_sha256 if evidence is not None else None,
            "access_allowed": evidence.allowed if evidence is not None else None,
            "access_reason": evidence.reason if evidence is not None else None,
            "content_analysis_state": content_state,
            "original_web_content_alert": native,
            "web_content_alert_with_context": native,
            "access_review_without_authority": True,
            "access_review_with_authority": access_review(capture, native),
        }
        path = self.directory / f"{capture.request_id}.json"
        if path.exists():
            raise ValueError("protected-access request receipt already exists")
        atomic(path, canonical(receipt) + b"\n")
        path.chmod(0o600)

    def check(self, case, response, service, requested):
        if case in self.results:
            raise AssertionError("duplicate protected-access comparison case")
        request_id = response.headers["x-capture-id"]
        assert len(request_id) == 32 and set(request_id) <= set("0123456789abcdef")
        receipt = json.loads((self.directory / f"{request_id}.json").read_bytes())
        assert receipt["request_id"] == request_id
        _, status, reason = EXPECTATIONS[case]
        assert receipt["status"] == response.status_code == status, case
        assert receipt["capture_state"] == "complete" and receipt["body_complete"] is True
        assert receipt["body_bytes"] == len(response.request.content)
        assert receipt["content_analysis_state"] == "evaluated"
        assert receipt["access_reason"] == reason, case
        assert receipt["target_sha256"] == hashlib.sha256(ACCESS_PATH.encode()).hexdigest()
        assert receipt["body_sha256"] == hashlib.sha256(response.request.content).hexdigest()
        binding = receipt["request_binding_sha256"]
        if reason is not None:
            with service._transaction() as (_, entries, _):
                match, = [entry for entry in entries if entry["kind"] == "access"
                          and entry.get("execution_request_sha256") == binding]
            assert match["session_id"] == requested["session_id"]
            assert match["resource_id"] == requested["resource_id"]
            assert match["action"] == requested["action"] == receipt["action"]
            assert match["allowed"] == receipt["access_allowed"] == (status == 200)
            assert match["reason_code"] == receipt["access_reason"] == reason
            assert match["session_version"] == receipt["session_version"]
            assert receipt["resource_id_sha256"] == digest([match["resource_id"]])
            assert receipt["policy_sha256"] == service.policy_digest
            assert receipt["provider_session_verified"] is True
        else:
            assert binding is None
            assert receipt["provider_session_verified"] is (case == "insufficient_current_role")
        self.results[case] = {
            key: receipt[key] for key in (
                "status", "provider_session_verified", "access_reason", "access_allowed",
                "original_web_content_alert", "web_content_alert_with_context",
                "access_review_without_authority", "access_review_with_authority",
            )
        }
        return receipt

    def report(self):
        assert self.results.keys() == EXPECTATIONS.keys()
        before, after = counts(), counts()
        engine_before, engine_after = counts(), counts()
        lost_content = lost_review = new_review_fp = 0
        for case, value in self.results.items():
            expected, _, _ = EXPECTATIONS[case]
            record(before, expected, value["access_review_without_authority"])
            record(after, expected, value["access_review_with_authority"])
            record(engine_before, expected, value["original_web_content_alert"])
            record(engine_after, expected, value["web_content_alert_with_context"])
            lost_content += expected and value["original_web_content_alert"] is True and (
                value["web_content_alert_with_context"] is not True
            )
            lost_review += expected and value["access_review_without_authority"] and (
                not value["access_review_with_authority"]
            )
            new_review_fp += not expected and not value["access_review_without_authority"] and (
                value["access_review_with_authority"]
            )
        return {
            "scope": "local protected-access controls, not an independent web payload benchmark",
            "access_review_without_authority": metrics(before),
            "access_review_with_authority": metrics(after),
            "gateway_access_content_detector_without_context": metrics(engine_before),
            "gateway_access_content_detector_with_context": metrics(engine_after),
            "lost_existing_content_alerts": lost_content,
            "lost_threat_access_reviews": lost_review,
            "new_access_review_false_positives": new_review_fp,
            "cases": self.results,
        }


def exercise(observer, client, lab, observed, auth_headers, expected_identity):
    def grant():
        # Attempt IDs describe distinct gateway admission events based on one
        # observed MFA session, rather than relabeling an IdP login as fresh.
        session_id = "web-" + uuid4().hex
        event = observed.event.model_copy(update={
            "event_id": "access-" + uuid4().hex, "timestamp": datetime.now(UTC),
        })
        source = lab.sign(event, session_id)
        response = client.post(
            "/zero-trust/signals/evaluate", json=source.model_dump(mode="json"), headers=auth_headers,
        )
        assert response.status_code == 200, f"gateway admission status {response.status_code}"
        value = response.json()
        assert value["session"]["status"] == "ACTIVE" and value["grant_token"], (
            value["session"]["status"], value["session"]["reason_codes"],
        )
        return {
            "session_id": value["session"]["session_id"],
            "resource_id": value["session"]["resource_id"],
            "action": "READ",
            "grant_token": value["grant_token"],
        }, value["session"]["version"]

    def send(case, body, headers=auth_headers):
        response = client.post(ACCESS_PATH, json=body, headers=headers)
        result = observer.check(case, response, lab.service, body)
        if result["provider_session_verified"]:
            assert result["provider_identity_sha256"] == expected_identity
            assert body["grant_token"] not in json.dumps(result)
        return result

    first, _ = grant()
    send("approved_read", first)
    send("previously_consumed_grant", first)
    second, _ = grant()
    send("different_resource", {**second, "resource_id": "remote-team"})
    send("approved_after_scope_denial", second)
    third, _ = grant()
    send("different_action", {**third, "action": "REMOTE_ACCESS"})
    send("approved_after_action_denial", third)
    fourth, _ = grant()
    chosen = "a" * 32
    result = send("approved_with_untrusted_request_id", fourth, {**auth_headers, "X-Capture-Id": chosen})
    assert result["request_id"] != chosen
    send("unknown_grant", {**fourth, "grant_token": "b" * 64})
    revoked, version = grant()
    lab.service.revoke(revoked["session_id"], SessionRevocationRequest(
        expected_version=version, note="Local integration control"
    ), lab.principal)
    result = send("revoked_gateway_session", revoked)
    assert result["session_version"] == version + 1
    send("missing_credentials", revoked, {})
