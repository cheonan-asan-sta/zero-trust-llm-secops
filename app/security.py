import hashlib
import hmac
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from functools import lru_cache
from typing import Annotated, Any, Literal

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError, PyJWKClient, PyJWKClientConnectionError, PyJWKClientError
from pydantic import Field

from app.api_key_accounts import load_accounts, load_authentication_json
from app.config import Settings, get_settings
from app.models import StrictModel
from app.services.authentication_admission import authentication_slot
from app.services.oidc_logout_store import LogoutStoreUnavailable, is_revoked
from app.services.settled_io import settled_io


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    RESPONDER = "responder"
    ADMIN = "admin"
    METRICS = "metrics"


_ROLE_IMPLICATIONS = {
    Role.VIEWER: {Role.VIEWER},
    Role.ANALYST: {Role.VIEWER, Role.ANALYST},
    Role.RESPONDER: {Role.VIEWER, Role.ANALYST, Role.RESPONDER},
    Role.ADMIN: {Role.VIEWER, Role.ANALYST, Role.RESPONDER, Role.ADMIN},
    Role.METRICS: {Role.METRICS},
}


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset[Role]
    auth_method: str
    authentication_expires_at: datetime | None = field(default=None, repr=False, compare=False)
    oidc_session_id: str | None = field(default=None, repr=False, compare=False)

    @property
    def effective_roles(self) -> frozenset[Role]:
        expanded: set[Role] = set()
        for role in self.roles:
            expanded.update(_ROLE_IMPLICATIONS[role])
        return frozenset(expanded)


_bearer = HTTPBearer(auto_error=False)
_TENANT_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")


class RevokedOIDCSubject(StrictModel):
    tenant_id: str = Field(pattern=_TENANT_PATTERN.pattern)
    subject: str = Field(min_length=1, max_length=128)


class OIDCRevocations(StrictModel):
    schema_version: Literal["oidc-revocations-1"] = Field(alias="schema")
    issuer: str = Field(min_length=1, max_length=2048)
    subjects: list[RevokedOIDCSubject] = Field(max_length=1000)


def _check_oidc_revocation(settings: Settings, principal: Principal) -> None:
    if settings.oidc_revoked_subjects_path is None:
        return
    try:
        policy = OIDCRevocations.model_validate(
            load_authentication_json(settings.oidc_revoked_subjects_path)
        )
        if policy.issuer != settings.oidc_issuer:
            raise ValueError("revocation policy issuer mismatch")
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise HTTPException(
            status_code=503, detail="OIDC revocation policy is unavailable"
        ) from exc
    if any(
        (row.tenant_id, row.subject) == (principal.tenant_id, principal.subject)
        for row in policy.subjects
    ):
        raise _unauthorized("Caller authority is revoked")


def oidc_authority_scope(settings: Settings) -> tuple:
    return (
        settings.auth_mode, settings.oidc_issuer, settings.oidc_audience, settings.oidc_jwks_url,
        settings.oidc_roles_claim, settings.oidc_tenant_claim, settings.oidc_revoked_subjects_path,
        settings.oidc_logout_db_path, settings.oidc_logout_client_id, settings.oidc_logout_access_lifetime_seconds,
    )


def _check_oidc_session_logout(settings: Settings, principal: Principal) -> None:
    path = settings.oidc_logout_db_path
    if path is None:
        return
    if principal.oidc_session_id is None:
        raise _unauthorized("OIDC session is required")
    try:
        revoked = is_revoked(
            path, settings.oidc_issuer, settings.oidc_logout_client_id, principal.oidc_session_id,
            now=datetime.now(UTC).timestamp(),
        )
    except LogoutStoreUnavailable as exc:
        raise HTTPException(503, "OIDC session revocation state is unavailable") from exc
    if revoked:
        raise _unauthorized("Caller session is logged out")


@lru_cache(maxsize=8)
def _jwks_client(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_jwk_set=True, lifespan=300)


def _unauthorized(detail: str = "Authentication required") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _parse_roles(value: object) -> frozenset[Role]:
    if isinstance(value, str):
        candidates = value.replace(",", " ").split()
    elif isinstance(value, list):
        candidates = [item for item in value if isinstance(item, str)]
    else:
        candidates = []
    roles = {
        Role(candidate.lower())
        for candidate in candidates
        if candidate.lower() in Role._value2member_map_
    }
    if not roles:
        raise _unauthorized("Token does not contain an allowed role")
    return frozenset(roles)


def _api_key_principal(api_key: str | None, settings: Settings) -> Principal:
    if not api_key or len(api_key) > 4096 or settings.api_key_sha256 is None:
        raise _unauthorized()
    actual_digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    return _api_key_digest_principal(actual_digest, settings)


def _api_key_digest_principal(actual_digest: str, settings: Settings) -> Principal:
    """Resolve server-owned authority without retaining the plaintext credential."""
    if settings.api_key_sha256 is None:
        raise _unauthorized()
    expected_digest = settings.api_key_sha256.get_secret_value().lower()
    accounts = []
    if settings.api_key_accounts_path is not None:
        try:
            accounts = load_accounts(settings.api_key_accounts_path, expected_digest)
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise HTTPException(
                status_code=503, detail="Authentication configuration is unavailable"
            ) from exc
    matched = None
    for account in accounts:
        if hmac.compare_digest(actual_digest, account.sha256) and account.enabled:
            matched = account
    if matched is not None:
        return Principal(
            subject=matched.subject,
            tenant_id=matched.tenant_id,
            roles=_parse_roles(matched.roles),
            auth_method="api_key",
        )
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise _unauthorized("Invalid API credential")
    return Principal(
        subject=settings.api_key_subject,
        tenant_id=settings.api_key_tenant_id,
        roles=_parse_roles(settings.api_key_role_list),
        auth_method="api_key",
    )


def _decode_oidc_token(token: str, settings: Settings) -> dict[str, Any]:
    if not settings.oidc_jwks_url or not settings.oidc_issuer or not settings.oidc_audience:
        raise _unauthorized("OIDC is not configured")
    client = _jwks_client(settings.oidc_jwks_url)
    signing_key = client.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=settings.oidc_audience,
        issuer=settings.oidc_issuer,
        options={"require": ["exp", "iat", "sub"]},
    )


async def _oidc_principal(
    credentials: HTTPAuthorizationCredentials | None,
    settings: Settings,
) -> Principal:
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or len(credentials.credentials) > settings.authentication_max_token_chars
    ):
        raise _unauthorized()
    try:
        claims = await settled_io(_decode_oidc_token, credentials.credentials, settings)
        subject = claims["sub"]
        tenant_id = claims[settings.oidc_tenant_claim]
        roles = _parse_roles(claims.get(settings.oidc_roles_claim))
        expiration = claims["exp"]
        if type(expiration) not in {int, float} or not math.isfinite(expiration):
            raise ValueError("OIDC expiration must be a finite NumericDate")
        authentication_expires_at = datetime.fromtimestamp(expiration, UTC)
    except HTTPException:
        raise
    except PyJWKClientConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Identity provider is temporarily unavailable",
        ) from exc
    except (
        InvalidTokenError,
        PyJWKClientError,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        OSError,
        RecursionError,
    ) as exc:
        raise _unauthorized("Invalid identity token") from exc
    # Preserve claim types: coercing null, numbers or booleans creates unintended tenant IDs.
    if (
        not isinstance(subject, str)
        or not subject
        or len(subject) > 128
        or not isinstance(tenant_id, str)
        or not _TENANT_PATTERN.fullmatch(tenant_id)
    ):
        raise _unauthorized("Token identity claims are invalid")
    session = claims.get("sid")
    session_id = session if isinstance(session, str) and 0 < len(session) <= 128 else None
    if settings.oidc_logout_db_path is not None:
        issued_at = claims["iat"]
        if (
            session_id is None
            or claims.get("azp") != settings.oidc_logout_client_id
            or "events" in claims
            or type(issued_at) is not int
            or type(expiration) is not int
            or not 0 < expiration - issued_at <= settings.oidc_logout_access_lifetime_seconds
        ):
            raise _unauthorized("Token is outside the registered OIDC session profile")
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        auth_method="oidc",
        authentication_expires_at=authentication_expires_at,
        oidc_session_id=session_id,
    )


async def _resolve_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    *,
    settings: Settings,
) -> Principal:
    if settings.auth_mode == "disabled":
        principal = Principal(
            subject="local-operator",
            tenant_id="local",
            roles=frozenset({Role.ADMIN}),
            auth_method="disabled",
        )

        def revalidate_local_mode():
            if get_settings().auth_mode != "disabled":
                raise _unauthorized("Caller authentication policy changed")

        request.state.authentication_revalidator = revalidate_local_mode
    elif settings.auth_mode == "api_key":
        principal = await settled_io(_api_key_principal, api_key, settings)
        # Retain only the digest in this request-local closure. Analysis/audit
        # boundaries recheck server-owned account changes without the raw key.
        digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()

        def revalidate_authority():
            current = get_settings()
            if (
                current.auth_mode != "api_key"
                or _api_key_digest_principal(digest, current) != principal
            ):
                raise _unauthorized("Caller authority changed during analysis")

        request.state.authentication_revalidator = revalidate_authority
    else:
        principal = await _oidc_principal(credentials, settings)

        admitted_scope = oidc_authority_scope(settings)
        app_state = getattr(request.scope.get("app"), "state", None)
        authority_check = getattr(app_state, "oidc_live_authority", None)

        def revalidate_oidc_scope():
            current = get_settings()
            if (
                oidc_authority_scope(current) != admitted_scope
                or datetime.now(UTC) >= principal.authentication_expires_at
            ):
                raise _unauthorized("Caller authentication policy changed or expired")
            _check_oidc_revocation(current, principal)
            _check_oidc_session_logout(current, principal)
            if getattr(app_state, "oidc_live_authority", None) is not authority_check:
                raise _unauthorized("Caller authority policy changed during request")
            if authority_check is not None:
                authority_check(current.oidc_issuer, principal)

        request.state.authentication_revalidator = revalidate_oidc_scope
    return principal


async def get_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Principal:
    settings = get_settings()
    mode = settings.auth_mode
    if mode == "disabled":
        snapshot = settings.model_copy(deep=True)
        if snapshot.auth_mode != mode:
            raise _unauthorized("Authentication policy changed while waiting")
        principal = await _resolve_principal(request, credentials, api_key, settings=snapshot)
        request.state.authentication_revalidator()
    else:
        # Cheap invalid input never reserves I/O capacity or reads a registry/JWKS.
        if mode == "api_key" and (
            not api_key or len(api_key) > 4096 or settings.api_key_sha256 is None
        ):
            raise _unauthorized()
        if mode == "oidc" and (
            credentials is None
            or credentials.scheme.lower() != "bearer"
            or len(credentials.credentials) > settings.authentication_max_token_chars
        ):
            raise _unauthorized()
        async with authentication_slot(request, settings):
            current = get_settings()
            # A slow decoder must not observe half of a later mutable configuration.
            snapshot = current.model_copy(deep=True)
            if snapshot.auth_mode != mode:
                raise _unauthorized("Authentication policy changed while waiting")
            principal = await _resolve_principal(request, credentials, api_key, settings=snapshot)
            await settled_io(request.state.authentication_revalidator)
    request.state.principal = principal
    return principal


def require_roles(*required: Role):
    async def authorize(principal: Annotated[Principal, Depends(get_principal)]) -> Principal:
        if not principal.effective_roles.intersection(required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role for this operation",
            )
        return principal

    return authorize
