"""Dashboard identity, portal journal and opt-in local rehearsal routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from app import serim_studio
from app.security import Principal, Role, require_roles
from app.serim_portal_activity import PortalDecisions, PortalRequestID, read_portal_activity

router = APIRouter(prefix="/auth", tags=["dashboard"])
portal_router = APIRouter(prefix="/dashboard", tags=["dashboard"])


portal_router.include_router(serim_studio.router)


@router.get("/me")
def current_identity(principal: Annotated[Principal, Depends(require_roles(Role.VIEWER))]):
    return {
        "subject": principal.subject,
        "tenant_id": principal.tenant_id,
        "roles": sorted(role.value for role in principal.effective_roles),
        "auth_method": principal.auth_method,
    }


@router.get("/dashboard-catalog")
def dashboard_catalog(request: Request,
                      _: Annotated[Principal, Depends(require_roles(Role.VIEWER))]):
    from app.dashboard_catalog import catalog

    return catalog(request.app)


@portal_router.get("/portal-activity", response_model=PortalDecisions, response_model_exclude_unset=True)
def portal_activity(
    response: Response,
    principal: Annotated[Principal, Depends(require_roles(Role.RESPONDER))],
    request_id: PortalRequestID = "",
) -> PortalDecisions:
    response.headers["Cache-Control"] = "no-store"
    return read_portal_activity(principal, request_id)
