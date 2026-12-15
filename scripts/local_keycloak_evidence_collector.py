"""Loopback Keycloak evidence collector for the local authorization acceptance suite."""

import hashlib
import hmac
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from jwt import InvalidTokenError, PyJWKClientError

from app import security
from app.models import AnalysisResult, AuthContext, EventAction, SecurityEvent
from app.services.auth_alert_triage import AuthAlertTriageResult
from app.services.remote_session_reviews import RemoteReviewAvailability, RemoteReviewStatus
from app.zero_trust_models import SessionEvaluationResult, SignedSessionSignal
from scripts.local_auth_attempt_lab import LocalAuthAttemptLab


@dataclass(frozen=True)
class LocalOTPBinding:
    subject: str
    tenant: str
    session: str
    expires_at: datetime
    token_sha256: str = field(repr=False)

    @classmethod
    def from_verified_claims(cls, claims, token, tenant):
        subject, session, expires = (claims.get(name) for name in ("sub", "sid", "exp"))
        if (not all(isinstance(value, str) and 0 < len(value) <= 128 for value in (subject, tenant, session))
                or type(expires) not in (int, float) or not math.isfinite(expires)):
            return None
        try:
            expires_at = datetime.fromtimestamp(expires, UTC)
        except (ValueError, OSError, OverflowError):
            return None
        return cls(subject, tenant, session, expires_at, hashlib.sha256(token.encode()).hexdigest())

    def matches(self, principal, token):
        return (
            principal.auth_method == "oidc"
            and principal.subject == self.subject
            and principal.tenant_id == self.tenant
            and principal.oidc_session_id == self.session
            and principal.authentication_expires_at == self.expires_at
            and datetime.now(UTC) < self.expires_at
            and hmac.compare_digest(self.token_sha256, hashlib.sha256(token.encode()).hexdigest())
        )


@dataclass(frozen=True)
class ObservedSignIn:
    response: httpx.Response
    event: SecurityEvent
    signal: SignedSessionSignal | None
    otp_binding: LocalOTPBinding | None = None


def submit_auth_alert_triage(gateway, event, evidence=None, *, headers):
    body = {"event": event.model_dump(mode="json")}
    if evidence is not None:
        body["evidence"] = evidence.model_dump(mode="json")
    try:
        response = gateway.post("/zero-trust/auth-alerts/triage", json=body, headers=headers,
                                follow_redirects=False)
        if response.status_code == 200:
            return AuthAlertTriageResult.model_validate_json(response.content).disposition
    except (ValueError, httpx.RequestError):
        pass
    return "needs_evidence"


class LocalKeycloakEvidenceCollector:
    """Issue an exact-attempt signal only from the configured local OTP realm."""

    def __init__(self, lab, settings, client):
        issuer = urlsplit(settings.oidc_issuer)
        if (
            issuer.scheme != "http"
            or issuer.hostname != "127.0.0.1"
            or issuer.username is not None
            or issuer.password is not None
            or issuer.query
            or issuer.fragment
        ):
            raise ValueError("the acceptance collector requires a loopback Keycloak issuer")
        self.lab = lab
        self.settings = settings
        self.client = client
        self.attempts = LocalAuthAttemptLab(lab)
        self.token_url = settings.oidc_issuer + "/protocol/openid-connect/token"
        self.metadata_url = settings.oidc_issuer + "/.well-known/openid-configuration"

    def sign_in(self, *, username, password, otp=None, action=EventAction.READ, resource_id=None):
        key = "keycloak-" + uuid4().hex
        self.attempts.open(key, action=action, resource_id=resource_id or "remote-read")
        event = self.attempts.begin_authentication(key)
        form = {
            "grant_type": "password",
            "client_id": self.settings.oidc_audience,
            "username": username,
            "password": password,
            "scope": "openid",
        }
        if otp is not None:
            form["otp"] = otp
        response = self.client.post(self.token_url, data=form, follow_redirects=False)
        if response.status_code not in {200, 400}:
            return ObservedSignIn(response, event, None)
        try:
            body = response.json()
        except ValueError:
            return ObservedSignIn(response, event, None)
        if not isinstance(body, dict):
            return ObservedSignIn(response, event, None)
        binding = None
        if response.status_code == 200:
            token = body.get("id_token")
            if not isinstance(token, str) or not isinstance(body.get("access_token"), str):
                return ObservedSignIn(response, event, None)
            try:
                claims = security._decode_oidc_token(token, self.settings)
            except (InvalidTokenError, PyJWKClientError):
                return ObservedSignIn(response, event, None)
            if (
                not otp
                or claims.get("preferred_username") != username
                or claims.get(self.settings.oidc_tenant_claim) != self.lab.principal.tenant_id
            ):
                return ObservedSignIn(response, event, None)
            auth = AuthContext(authentication_result="success", mfa="success")
            binding = LocalOTPBinding.from_verified_claims(
                claims, token, claims[self.settings.oidc_tenant_claim]
            )
        elif body.get("error") == "invalid_grant":
            # Keycloak reports invalid_grant for multiple causes. Do not infer a factor failure.
            auth = AuthContext(authentication_result="failure", mfa="unknown", failed_attempts=1)
        else:
            return ObservedSignIn(response, event, None)
        event = event.model_copy(update={"auth_context": auth})
        return ObservedSignIn(response, event, self.lab.sign(event, key), binding)

    def evaluate_sign_in(self, observed, gateway, *, headers):
        """Submit the original policy evaluation before requesting advisory triage."""
        evaluation = None
        evidence = observed.signal
        if evidence is not None:
            evaluation = gateway.post("/zero-trust/signals/evaluate", headers=headers,
                                      json=evidence.model_dump(mode="json"), follow_redirects=False)
            if evaluation.status_code != 200:
                evidence = None
        disposition = submit_auth_alert_triage(gateway, observed.event, evidence, headers=headers)
        return evaluation, disposition

    def analyze_remote_sign_in(
        self, observed: ObservedSignIn, gateway, *, headers,
        review_wait_seconds: float = 3.0, review_followup_seconds: float = 10.0,
    ) -> tuple[SessionEvaluationResult | None, AnalysisResult]:
        """Evaluate the signed observation and forward it for advisory detection."""
        if observed.event.action != EventAction.REMOTE_ACCESS:
            raise ValueError("remote sign-in analysis requires a remote access event")
        if not math.isfinite(review_wait_seconds) or not 0 <= review_wait_seconds <= 15:
            raise ValueError("remote review wait must be between 0 and 15 seconds")
        if not math.isfinite(review_followup_seconds) or not 0 <= review_followup_seconds <= 30:
            raise ValueError("remote review follow-up wait must be between 0 and 30 seconds")
        signal = observed.signal
        if signal is None:
            response = gateway.post(
                "/analysis", json=observed.event.analysis_payload(), headers=headers,
                follow_redirects=False,
            )
            response.raise_for_status()
            return None, AnalysisResult.model_validate_json(response.content)
        if signal.event.analysis_payload() != observed.event.analysis_payload():
            raise ValueError("remote sign-in event does not match the signed observation")
        body = signal.model_dump(mode="json")
        result = gateway.post(
            "/zero-trust/signals/evaluate", json=body, headers=headers, follow_redirects=False,
        )
        result.raise_for_status()
        evaluation = SessionEvaluationResult.model_validate_json(result.content)
        review_status = self._wait_for_remote_review(gateway, headers, body, signal, review_wait_seconds)
        # A transport or verification failure must not silently generate another
        # analysis for a request that may already have an audit record.
        response = gateway.post(
            "/analysis/verified-session", json=body, headers=headers, follow_redirects=False,
        )
        response.raise_for_status()
        initial = AnalysisResult.model_validate_json(response.content)
        if (
            review_status == "missing"
            and "remote_review" not in (initial.verification_context or {})
            and self._wait_for_remote_review(
                gateway, headers, body, signal, review_followup_seconds, stop_on_stale=True,
            ) == "ready"
        ):
            return evaluation, self._send_remote_followup(gateway, headers, body, signal, initial)
        return evaluation, initial

    @staticmethod
    def _send_remote_followup(gateway, headers, body, signal, initial):
        for attempt in range(3):
            if (signal.expires_at - datetime.now(UTC)).total_seconds() <= 1:
                break
            try:
                response = gateway.post(
                    "/analysis/verified-session", json=body, headers=headers, follow_redirects=False,
                    params={"followup_of": initial.analysis_id},
                )
            except httpx.RequestError:
                pass
            else:
                if response.status_code in {401, 403, 404, 409, 410}:
                    break
                if response.status_code not in {429, 503}:
                    response.raise_for_status()
                    return AnalysisResult.model_validate_json(response.content)
            if attempt < 2:
                sleep(1)
        return initial

    @staticmethod
    def _wait_for_remote_review(
        gateway, headers, body, signal, wait_seconds, *, stop_on_stale=False,
    ) -> RemoteReviewStatus:
        # Reserve time for the existing verified analysis rather than wait out the signed evidence.
        remaining = (signal.expires_at - datetime.now(UTC)).total_seconds() - 15
        deadline = monotonic() + min(wait_seconds, max(0, remaining))
        while (remaining := deadline - monotonic()) > 0:
            try:
                response = gateway.post(
                    "/analysis/verified-session/review-status", json=body, headers=headers,
                    follow_redirects=False, timeout=remaining,
                )
            except httpx.RequestError:
                return "unavailable"
            if response.status_code in {404, 405, 503} or (
                stop_on_stale and response.status_code in {401, 403, 409, 410}
            ):
                return "unavailable"
            response.raise_for_status()
            status = RemoteReviewAvailability.model_validate_json(response.content).status
            if status != "missing":
                return status
            if (remaining := deadline - monotonic()) > 0:
                sleep(min(0.25, remaining))
        return "missing"

    def cancel_before_authentication(self, event_id, gateway, *, headers):
        event = self.attempts.pending[event_id]
        receipt = self.attempts.cancel(event_id)
        return receipt, submit_auth_alert_triage(gateway, event, receipt, headers=headers)

    def check_readiness_for_triage(self, event_id, gateway, *, headers):
        event = self.attempts.pending[event_id]
        receipt = self.probe_readiness(event_id)
        return receipt, submit_auth_alert_triage(gateway, event, receipt, headers=headers)

    def probe_readiness(self, event_id):
        return self.attempts.check_upstream(
            event_id, lambda: self.client.get(self.metadata_url, follow_redirects=False)
        )
