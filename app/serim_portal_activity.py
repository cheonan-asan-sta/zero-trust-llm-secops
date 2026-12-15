"""Read decisions directly from the optional local WordPress portal journal."""
import hashlib
import ssl
from http.client import HTTPConnection
from http.client import HTTPException as HTTPClientError
from typing import Annotated, Literal
from urllib.parse import urlencode

from fastapi import HTTPException, Query
from pydantic import Field

from app.config import get_settings
from app.models import StrictModel
from app.security import Principal

RequestID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]


class PortalProfile(StrictModel):
    backend_port: int = Field(ge=1024, le=65535)
    tenant_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    mtls: bool = False
    studio: bool = False
    advisory: bool = False
    bridge: str = Field(pattern=r"^[0-9a-f]{64}$")


class PortalDecision(StrictModel):
    request_id: RequestID
    document_id: int = Field(ge=0)
    subject_id: int | None = Field(default=None, ge=1)
    action: Literal[
        "download", "upload", "grant", "revoke", "request_access", "review_access",
        "approve_request", "decline_request",
        "device_risk", "suspend_account", "restore_account",
    ]
    outcome: Literal[
        "device_revoked", "allowed", "approval_missing", "approval_revoked", "approval_expired",
        "session_required", "file_rejected", "operator_required", "declined", "document_missing",
        "approved", "pending", "already_pending", "no_active_approval",
        "account_suspended", "account_restored", "account_unchanged",
    ]
    recorded_at: str = Field(pattern=r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")


class StudioPolicy(StrictModel):
    before: Literal["ALLOW"]
    after: Literal["DENY"]
    status: Literal["REVOKED"]
    risk_score: int = Field(ge=0, le=100)
    initial_score: int = Field(ge=0, le=100)
    reasons: list[str]
    evidence: list[str]
    version: str
    previous_grant_denied: Literal[True]


class StudioCase(StrictModel):
    document_id: int = Field(ge=1)
    subject_id: int = Field(ge=1)
    title: str = Field(max_length=150)
    employee: str = Field(max_length=250)
    active: bool
    grant_ref: RequestID
    approved_at: str
    allowed_ref: RequestID | None
    allowed_at: str | None
    risk_ref: RequestID | None
    risk_at: str | None
    denied_ref: RequestID | None
    denied_at: str | None
    policy: StudioPolicy | None


class ChannelEvidence(StrictModel):
    protocol: Literal["TLSv1.2", "TLSv1.3"]
    client: str = Field(pattern=r"^[0-9a-f]{12}$")
    server: str = Field(pattern=r"^[0-9a-f]{12}$")


class StudioState(StrictModel):
    channel: ChannelEvidence | None = None
    current: StudioCase | None
    advisory: bool = False


class PortalDecisions(StrictModel):
    studio: StudioState | None = None
    records: list[PortalDecision] = Field(max_length=25)


PortalRequestID = Annotated[str, Query(pattern=r"^(?:[0-9a-f]{32})?$")]


def portal_profile(principal: Principal) -> PortalProfile:
    settings = get_settings()
    path = settings.serim_portal_activity_profile
    if settings.app_environment not in {"local", "test"} or path is None:
        raise HTTPException(status_code=404, detail="Portal activity is disabled")
    if principal.auth_method != "api_key":
        raise HTTPException(status_code=403, detail="Portal activity requires authenticated local operations")
    try:
        if path.is_symlink() or not path.is_file():
            raise OSError("Portal profile is unavailable")
        with path.open("rb") as stream:
            body = stream.read(2049)
        if len(body) > 2048:
            raise ValueError("Portal profile is too large")
        profile = PortalProfile.model_validate_json(body)
    except (OSError, ValueError):
        raise HTTPException(status_code=503, detail="Portal activity source is unavailable") from None
    if profile.tenant_id != principal.tenant_id:
        raise HTTPException(status_code=403, detail="Portal activity requires the configured tenant")

    return profile


def read_portal_activity(principal: Principal, request_id: str) -> PortalDecisions:
    return read_journal(portal_profile(principal), request_id)


class StudioConnection(HTTPConnection):
    proof: ChannelEvidence | None = None

    def connect(self):
        folder = get_settings().serim_portal_activity_profile.parent
        context = ssl.create_default_context(cafile=folder / "studio-ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(folder / "studio-client.pem")
        super().connect()
        self.sock = context.wrap_socket(self.sock, server_hostname="portal.serim.test")
        self.protocol = self.sock.version()
        self.server = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()

    def getresponse(self):
        response = super().getresponse()
        peer = response.getheader("X-Studio-Peer", "")
        if len(peer) != 64:
            response.close()
            raise ValueError("Missing authenticated client")
        self.proof = ChannelEvidence(protocol=self.protocol, client=peer[:12], server=self.server[:12])
        return response


def control_connection(profile: PortalProfile, timeout: float):
    cls = StudioConnection if profile.mtls else HTTPConnection
    return cls("127.0.0.1", profile.backend_port, timeout=timeout)


def read_journal(profile: PortalProfile, request_id: str) -> PortalDecisions:
    connection = control_connection(profile, 2.5)
    try:
        route = "/_serim/audit?" + urlencode({"request_id": request_id})
        connection.request("GET", route, headers={"X-Fixture-Bridge": profile.bridge})
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("Unexpected status or media type")
        body = response.read(32769)
        if len(body) > 32768:
            raise ValueError("Portal activity response is too large")
        result = PortalDecisions.model_validate_json(body)
        if result.studio is not None:
            if not profile.studio or request_id:
                raise ValueError("Unexpected studio response")
            result.studio.advisory = profile.advisory
            # Evidence comes only from the authenticated socket, never from journal JSON.
            result.studio.channel = connection.proof if profile.mtls else None
        if request_id and any(record.request_id != request_id for record in result.records):
            raise ValueError("Portal activity response did not match its request")
        return result
    except (HTTPClientError, OSError, ValueError):
        raise HTTPException(status_code=503, detail="Portal activity source is unavailable") from None
    finally:
        connection.close()
