"""Receive signed Keycloak session logout notifications."""

from time import time
from urllib.parse import parse_qsl

import jwt
from fastapi import APIRouter, HTTPException, Request, Response
from jwt import InvalidTokenError, PyJWKClientConnectionError, PyJWKClientError

from app.config import Settings, get_settings
from app.security import _jwks_client, oidc_authority_scope
from app.services.authentication_admission import authentication_slot
from app.services.oidc_logout_store import (
    MAX_LOGOUT_EVENT_AGE_SECONDS,
    LogoutStoreUnavailable,
    record_logout,
)
from app.services.settled_io import settled_io

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
router = APIRouter(tags=["OIDC"])


def _accept_event(token: str, settings: Settings) -> None:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or header.get("typ") not in (None, "JWT", "logout+jwt"):
            raise ValueError("Unsupported logout token type")
        key = _jwks_client(settings.oidc_jwks_url).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token, key.key, algorithms=["RS256"], issuer=settings.oidc_issuer,
            audience=settings.oidc_logout_client_id,
            options={"require": ["iss", "aud", "iat", "exp", "jti", "sid", "events"]},
        )
        now = int(time())
        issued, expires = claims["iat"], claims["exp"]
        event, session = claims["jti"], claims["sid"]
        events = claims["events"]
        if (
            type(issued) is not int or type(expires) is not int
            or not 0 <= now - issued <= MAX_LOGOUT_EVENT_AGE_SECONDS
            or not issued < expires
            or not isinstance(event, str) or not 0 < len(event) <= 256
            or not isinstance(session, str) or not 0 < len(session) <= 128
            or not isinstance(events, dict) or not isinstance(events.get(LOGOUT_EVENT), dict)
            or "nonce" in claims
        ):
            raise ValueError("Invalid logout claims")
        if oidc_authority_scope(get_settings()) != oidc_authority_scope(settings):
            raise HTTPException(503, "OIDC settings changed during logout verification")
        retention = max(settings.oidc_logout_access_lifetime_seconds, MAX_LOGOUT_EVENT_AGE_SECONDS)
        record_logout(
            settings.oidc_logout_db_path, settings.oidc_issuer, settings.oidc_logout_client_id,
            session, event, now=now, retain_until=now + retention + 1,
        )
    except PyJWKClientConnectionError as exc:
        raise HTTPException(503, "Identity provider is temporarily unavailable") from exc
    except LogoutStoreUnavailable as exc:
        raise HTTPException(503, "OIDC session revocation state is unavailable") from exc
    except (InvalidTokenError, PyJWKClientError, ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
        raise HTTPException(400, "Invalid OIDC logout notification") from exc


@router.post("/auth/oidc/backchannel-logout", response_class=Response)
async def backchannel_logout(request: Request) -> Response:
    settings = get_settings().model_copy(deep=True)
    if settings.auth_mode != "oidc" or settings.oidc_logout_db_path is None:
        raise HTTPException(404, "OIDC back-channel logout is disabled")
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != (
        "application/x-www-form-urlencoded"
    ):
        raise HTTPException(415, "OIDC logout requires a form body")
    body = await request.body()
    if len(body) > settings.authentication_max_token_chars * 3 + 1024:
        raise HTTPException(413, "OIDC logout form is too large")
    try:
        tokens = [
            value for name, value in parse_qsl(
                body.decode("ascii"), max_num_fields=32, keep_blank_values=True, errors="strict"
            )
            if name == "logout_token"
        ]
    except ValueError as exc:
        raise HTTPException(400, "Invalid OIDC logout form") from exc
    if len(tokens) != 1 or not 0 < len(tokens[0]) <= settings.authentication_max_token_chars:
        raise HTTPException(400, "Invalid OIDC logout form")
    async with authentication_slot(request, settings):
        await settled_io(_accept_event, tokens[0], settings)
    return Response(status_code=200, headers={"Cache-Control": "no-store"})
