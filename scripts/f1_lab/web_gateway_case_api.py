"""Explicit installation on the local case API. No routes exist by default."""

from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response

from app.config import get_settings
from app.security import Principal, Role, require_roles
from scripts.f1_lab.web_evidence_ledger import require
from scripts.f1_lab.web_gateway_case_review import CASE, CaseGatewayReview

ROUTE = "/cases/{case_id}/web-gateway-observation"
Analyst = Annotated[Principal, Depends(require_roles(Role.ANALYST))]


def install(app, review, current_store):
    require(
        get_settings().app_environment in {"local", "test"}
        and type(review) is CaseGatewayReview
        and current_store() is review.cases
        and not any(getattr(r, "path", None) == ROUTE for r in app.routes),
        "case_gateway_install",
    )

    # Mount before serving, only on the operator's chosen app. No write/registration endpoint.
    @app.get(ROUTE, tags=["local-case-review"], response_model=None)
    def read(case_id: str, principal: Analyst, request: Request, response: Response):
        response.headers["Cache-Control"] = "no-store"
        now = datetime.now(UTC)
        authority = getattr(request.state, "authentication_revalidator", None)
        if (
            not callable(authority)
            or principal.auth_method not in {"api_key", "oidc"}
            or (
                principal.authentication_expires_at is not None
                and principal.authentication_expires_at <= now
            )
        ):
            raise HTTPException(
                403, "Authenticated analyst required", headers={"Cache-Control": "no-store"}
            )
        try:
            local = all(
                ip_address(request.scope[side][0]).is_loopback for side in ("server", "client")
            )
        except (ValueError, KeyError, TypeError, IndexError):
            local = False
        if (
            not local
            or get_settings().app_environment not in {"local", "test"}
            or current_store() is not review.cases
            or principal.tenant_id != review.scope.tenant_id
            or not CASE.fullmatch(case_id)
        ):
            raise HTTPException(404, "Case not found", headers={"Cache-Control": "no-store"})
        case = review.cases.get(case_id, principal.tenant_id)
        if case is None or case.tenant_id != principal.tenant_id:
            raise HTTPException(404, "Case not found", headers={"Cache-Control": "no-store"})
        if request.query_params:
            raise HTTPException(
                422,
                "Observation lookups accept no query fields",
                headers={"Cache-Control": "no-store"},
            )
        result = {"state": "unverified"}
        if review.slot.acquire(blocking=False):
            try:
                result = review.observation(case, before_publish=authority)
            except ValueError:
                pass
            finally:
                review.slot.release()
        if result["state"] == "unverified":
            authority()
        if (
            get_settings().app_environment not in {"local", "test"}
            or current_store() is not review.cases
        ):
            raise HTTPException(404, "Case not found", headers={"Cache-Control": "no-store"})
        return {"case_id": case.case_id, "observation": result}

    app.openapi_schema = None
