"""Signed local WordPress login observations and their audit projection."""

from datetime import datetime
from typing import Literal

from pydantic import Field, model_serializer, model_validator

from app.models import StrictModel

WORDPRESS_LOGIN_RESOURCE = "wordpress:login"
WORDPRESS_LOGIN_ID = r"^[a-f0-9]{32}$"


class WordPressLoginEvidence(StrictModel):
    schema_version: Literal["zt-wordpress-login-1"] = "zt-wordpress-login-1"
    request_id: str = Field(pattern=WORDPRESS_LOGIN_ID)
    event_digest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    records_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    outcome: Literal["policy_denied", "service_fault_after_authentication", "accepted", "invalid"]
    http_status: Literal[200, 302, 503]
    prior_failures_60s: int | None = Field(default=None, strict=True, ge=2, le=100)
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$", repr=False)

    @model_serializer(mode="wrap")
    def serialize_evidence(self, handler):
        data = handler(self)
        if self.prior_failures_60s is None:
            data.pop("prior_failures_60s", None)
        return data

    @model_validator(mode="after")
    def bounded_observation(self):
        if (
            self.issued_at.utcoffset() is None
            or self.expires_at.utcoffset() is None
            or not 0 < (self.expires_at - self.issued_at).total_seconds() <= 30
            or (self.prior_failures_60s is not None and self.outcome != "invalid")
            or self.http_status
            not in {
                "policy_denied": {200, 503},
                "service_fault_after_authentication": {503},
                "accepted": {302},
                "invalid": {200},
            }[self.outcome]
        ):
            raise ValueError("invalid WordPress login observation")
        return self
