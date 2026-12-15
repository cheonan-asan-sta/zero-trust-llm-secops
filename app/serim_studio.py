"""Opt-in local rehearsal. WordPress owns grants. The LLM has no write path."""
import json
import os
from datetime import UTC, datetime
from http.client import HTTPException as HTTPClientError
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Annotated
from uuid import uuid4

from dotenv import dotenv_values
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from openai import OpenAIError
from pydantic import SecretStr

from app.analyzers.openai_analyzer import OpenAIAnalyzer
from app.config import get_settings
from app.models import SecurityEvent, StrictModel
from app.scenarios import synthetic_events
from app.security import Principal, Role, require_roles
from app.serim_portal_activity import (
    PortalProfile,
    RequestID,
    StudioCase,
    StudioPolicy,
    control_connection,
    portal_profile,
    read_journal,
)
from app.services.zero_trust import ZeroTrustOperations
from app.zero_trust_models import ProtectedAccessRequest, SessionEvaluationRequest

router = APIRouter(prefix="/portal-activity")
Responder = Annotated[Principal, Depends(require_roles(Role.RESPONDER))]


class Selection(StrictModel):
    grant_ref: RequestID


def selected(request: Request, selection: Selection, principal: Principal) -> tuple[PortalProfile, StudioCase]:
    profile = portal_profile(principal)
    if not profile.studio:
        raise HTTPException(404, "Studio disabled")
    if (request.headers.get("x-dashboard-action") != "1"
            or request.headers.get("origin") != f"{request.url.scheme}://{request.url.netloc}"
            or request.url.hostname != "127.0.0.1"
            or not request.client or request.client.host != "127.0.0.1"):
        raise HTTPException(403, "Local dashboard action required")
    state = read_journal(profile, "").studio
    if not state or not state.current or state.current.grant_ref != selection.grant_ref:
        raise HTTPException(409, "Approval changed")
    return profile, state.current


def observation(actor: int, compromised: bool, now: datetime) -> SecurityEvent:
    # The policy evaluates a synthetic device and MFA context. Never copy
    # uploaded text, account names, file names or grant tokens into the event.
    data = synthetic_events()[0].model_dump(mode="json", exclude={"ground_truth"})
    data.update(event_id="demo-" + uuid4().hex, timestamp=now)
    data["user"].update(user_id=f"demo-employee-{actor}", role="employee", active=True)
    data["resource"].update(resource_id="zt-demo-documents", required_role=None)
    data["auth_context"].update(authentication_result="success", mfa="success")
    data["device"].update(device_id="demo-workstation", managed=True,
                          security_posture="compromised" if compromised else "healthy")
    return SecurityEvent.model_validate(data)


def evaluate(case: StudioCase, principal: Principal) -> StudioPolicy:
    # Each approval gets its own isolated policy replay, never the operational DB.
    with TemporaryDirectory() as folder:
        engine = ZeroTrustOperations(Path(folder) / "replay.sqlite3")
        session_id = "demo-" + case.grant_ref

        def step(version: int):
            now = datetime.now(UTC)
            return engine.evaluate(SessionEvaluationRequest(
                session_id=session_id, expected_version=version,
                event=observation(case.subject_id, version == 1, now),
            ), principal, now=now)

        first = step(0)
        if first.session.decision != "ALLOW" or not first.grant_token:
            raise HTTPException(409, "Baseline policy not satisfied")
        second = step(1)
        previous = engine.access(ProtectedAccessRequest(
            session_id=session_id, resource_id="zt-demo-documents", action="READ", grant_token=first.grant_token,
        ), principal, now=datetime.now(UTC))
        after = second.session
        if after.decision != "DENY" or after.status != "REVOKED" or previous.allowed:
            raise HTTPException(409, "No verified policy revocation")
        return StudioPolicy(
            before=first.session.decision, after=after.decision, status=after.status,
            initial_score=first.session.risk_score, risk_score=after.risk_score,
            reasons=after.reason_codes, evidence=after.evidence, version=after.policy_version,
            previous_grant_denied=not previous.allowed,
        )


@router.post("/device-risk")
def device_risk(body: Selection, request: Request, response: Response, principal: Responder):
    response.headers["Cache-Control"] = "no-store"
    profile, case = selected(request, body, principal)
    if case.risk_ref:
        return {"risk_ref": case.risk_ref}
    if not case.active or not case.allowed_ref:
        raise HTTPException(409, "An active approval and prior download are required")
    policy = evaluate(case, principal)
    ref = uuid4().hex
    payload = case.model_dump(include={"document_id", "subject_id", "grant_ref", "allowed_ref"})
    payload["policy"] = policy.model_dump()
    connection = control_connection(profile, 3)
    try:
        connection.request("POST", "/_serim/studio", body=json.dumps(payload), headers={
            "X-Fixture-Bridge": profile.bridge, "X-Request-ID": ref, "Content-Type": "application/json",
        })
        reply = connection.getresponse()
        if reply.status == 409:
            raise HTTPException(409, "Approval changed")
        if reply.status != 200 or json.loads(reply.read(512)) != {"risk_ref": ref}:
            raise ValueError("Missing receipt")
        return {"risk_ref": ref}
    except (HTTPClientError, OSError, ValueError):
        raise HTTPException(503, "Check the portal journal before retrying") from None
    finally:
        connection.close()


_advisory_lock = Lock()
_requested: set[str] = set()


@router.post("/advisory")
def advisory(body: Selection, request: Request, response: Response, principal: Responder):
    import asyncio

    response.headers["Cache-Control"] = "no-store"
    profile, case = selected(request, body, principal)
    settings = get_settings()
    if not profile.advisory:
        raise HTTPException(404, "Advisory disabled")
    if not case.risk_ref or not case.policy:
        raise HTTPException(409, "Policy result required")
    # Optional local file stays outside the runtime, API profile and worker environment.
    source = os.environ.get("SERIM_STUDIO_OPENAI_FILE")
    if source:
        try:
            with Path(source).open(encoding="utf-8-sig") as stream:
                values = dotenv_values(stream=stream, interpolate=False)
            model = values.get("OPENAI_MODEL") or settings.openai_model
            key = values.get("OPENAI_API_KEY")
            if not key or model != "gpt-5.4-mini" or os.environ.get("OPENAI_BASE_URL"):
                raise ValueError("Unsupported studio configuration")
            settings = settings.model_copy(update={
                "openai_api_key": SecretStr(key), "openai_model": model,
                "openai_compact_legacy_output": True, "openai_few_shot_count": 0,
            })
        except (ValueError, OSError):
            raise HTTPException(503, "Local advisory configuration unavailable") from None
    if not settings.openai_api_key:
        raise HTTPException(404, "Advisory disabled")
    with _advisory_lock:
        if case.risk_ref in _requested or len(_requested) >= 5:
            raise HTTPException(409, "Advisory already requested or rehearsal limit reached")
        _requested.add(case.risk_ref)

    async def explain():
        analyzer = OpenAIAnalyzer(settings, single_attempt=True)
        try:
            # Even the local numeric subject ID is replaced in the external request.
            return await asyncio.wait_for(analyzer.analyze(observation(1, True, datetime.now(UTC))), 20)
        finally:
            await analyzer.close()

    try:
        review = asyncio.run(explain())
    except (OpenAIError, TimeoutError, ValueError, RuntimeError, OSError):
        raise HTTPException(503, "Advisory unavailable") from None
    return {"risk_ref": case.risk_ref, "model": settings.openai_model, "assessment": review}
