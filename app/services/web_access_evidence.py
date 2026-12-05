"""Internal request correlation for the optional local protected-access observer."""

import hashlib
import json
from dataclasses import dataclass

from app.security import Principal
from app.zero_trust_models import ProtectedAccessRequest, ProtectedAccessResult

CAPTURE_STATE = "local_web_access_capture"
EVIDENCE_STATE = "local_web_access_evidence"
ACCESS_PATH = "/zero-trust/protected-access"


def digest(fields):
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def provider_identity(principal, issuer):
    if (not isinstance(principal, Principal) or principal.auth_method != "oidc"
            or not principal.oidc_session_id or not isinstance(issuer, str) or not issuer):
        return None
    return digest([issuer, principal.tenant_id, principal.subject, principal.oidc_session_id])


@dataclass(frozen=True)
class WebAccessCapture:
    request_id: str
    method: str
    target_sha256: str
    body_sha256: str

    def correlate(self, principal: Principal, access: ProtectedAccessRequest, policy_sha256: str,
                  issuer: str):
        identity = provider_identity(principal, issuer)
        if identity is None:
            return None
        binding = digest([
            "protected-web-access-v1", self.request_id, self.method, self.target_sha256,
            self.body_sha256, identity, access.session_id, access.resource_id, access.action.value,
            policy_sha256,
        ])
        return binding, identity


@dataclass(frozen=True)
class WebAccessEvidence:
    capture: WebAccessCapture
    binding_sha256: str
    identity_sha256: str
    policy_sha256: str
    resource_id: str
    action: str
    session_version: int | None
    allowed: bool
    reason: str

    @classmethod
    def from_result(cls, capture, correlation, policy_sha256, access, result: ProtectedAccessResult):
        return cls(
            capture, *correlation, policy_sha256, access.resource_id, access.action.value,
            result.session_version, result.allowed, result.reason_code,
        )
