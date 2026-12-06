"""Verify a pinned local WordPress collector before accepting its login evidence."""

import base64
import hashlib
import json
from datetime import datetime

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import Field

from app.models import StrictModel, WordPressLoginReview
from app.services.session_analysis_evidence import event_digest
from app.services.trusted_signals import SignalRegistryUnavailable, SignalRejected
from app.wordpress_login_models import WORDPRESS_LOGIN_RESOURCE


class WordPressLoginTrust(StrictModel):
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    collector_subject: str = Field(min_length=1, max_length=128)
    active_from: datetime
    active_until: datetime
    public_key_pem: str = Field(min_length=1, max_length=1024)


def canonical_evidence(proof):
    return json.dumps(
        proof.model_dump(mode="json", exclude={"signature"}),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def local_authority(settings, principal, now):
    path = settings.wordpress_login_trust_path
    if settings.app_environment not in {"local", "test"} or path is None:
        raise SignalRejected("local WordPress login delivery is disabled")
    if principal.auth_method != "api_key":
        raise SignalRejected("WordPress login requires a dedicated service identity")
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("expected a pinned WordPress trust file")
        with path.open("rb") as stream:
            body = stream.read(8193)
        if len(body) > 8192:
            raise ValueError("WordPress login trust file too large")
        trust = WordPressLoginTrust.model_validate_json(body)
        key = load_pem_public_key(trust.public_key_pem.encode())
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("WordPress login key must be Ed25519")
        if trust.active_from.utcoffset() is None or trust.active_until.utcoffset() is None:
            raise ValueError("WordPress login key interval requires a timezone")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise SignalRegistryUnavailable("WordPress login trust file unavailable") from exc
    if (
        principal.tenant_id != trust.tenant_id
        or principal.subject != trust.collector_subject
        or not trust.active_from <= now < trust.active_until
    ):
        raise SignalRejected("WordPress login collector scope rejected")
    return trust, key, hashlib.sha256(body).hexdigest()


def evidence_review(proof, event, authority, now):
    if proof is None:
        return WordPressLoginReview(disposition="review", evidence_state="missing")
    trust, public, source = authority
    if (
        event.resource.resource_id != WORDPRESS_LOGIN_RESOURCE
        or event.event_id != f"wp-login-{proof.request_id}"
        or proof.event_digest_sha256 != event_digest(event)
        or not trust.active_from <= proof.issued_at <= now
        or proof.expires_at > trust.active_until
        or not 0 <= (proof.issued_at - event.timestamp).total_seconds() <= 30
    ):
        raise SignalRejected("WordPress login evidence binding rejected")
    try:
        raw = base64.urlsafe_b64decode(proof.signature + "==")
        if base64.urlsafe_b64encode(raw).decode().rstrip("=") != proof.signature:
            raise ValueError("noncanonical WordPress login signature")
        public.verify(raw, canonical_evidence(proof))
    except (InvalidSignature, ValueError) as exc:
        raise SignalRejected("WordPress login evidence signature rejected") from exc
    if now >= proof.expires_at:
        return WordPressLoginReview(disposition="review", evidence_state="expired")
    return WordPressLoginReview(
        disposition="repeated_invalid" if proof.prior_failures_60s is not None else proof.outcome,
        evidence_state="verified",
        request_id=proof.request_id,
        source_digest_sha256=source,
        records_sha256=proof.records_sha256,
    )
