"""Optional local static-response receipts from an observed Uvicorn h11 write boundary."""

import base64
import hashlib
import ipaddress
import os
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field
from uvicorn.protocols.http.h11_impl import RequestResponseCycle

from app.config import get_settings
from app.models import StrictModel
from scripts.f1_lab.native_jsonl import decode
from scripts.f1_lab.operation_context import canonical
from scripts.f1_lab.web_evidence_ledger import require
from scripts.f1_lab.web_verified_context import SHA, Identifier, Window, digest, proof_bytes

MAX_BYTES = 16 * 1024**2
MAX_AGE = timedelta(seconds=30)
EMPTY = hashlib.sha256(b"").hexdigest()
APPLICATION_ID = 0x5A545743


class StaticFileScope(StrictModel, frozen=True):
    """Operator-pinned target, file bytes and signing namespace."""
    tenant_id: Identifier
    server_id: Identifier
    target_sha256: SHA
    file_sha256: SHA
    file_bytes: int = Field(strict=True, gt=0, le=MAX_BYTES)


class CompletionReceipt(Window):
    schema_version: Literal["zt-web-static-completion-1"] = "zt-web-static-completion-1"
    boundary: Literal["local_uvicorn_h11_transport"] = "local_uvicorn_h11_transport"
    request_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    request_sha256: SHA
    scope: StaticFileScope
    method: Literal["GET"] = "GET"
    status: Literal[200] = 200
    bytes_sent: int = Field(strict=True, gt=0, le=MAX_BYTES)
    body_sha256: SHA
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$", repr=False)


def _binding(record, scope):
    require(record["schema"] == "zt-web-request-capture-1"
            and re.fullmatch(r"[0-9a-f]{32}", record["request_id"])
            and record["capture_state"] == "complete" and record["body_complete"] is True
            and type(record["body_bytes"]) is int and record["body_bytes"] == 0
            and record["body_sha256"] == EMPTY and record["method"] == "GET"
            and type(record["status"]) is int and record["status"] == 200
            and record["target_sha256"] == scope.target_sha256, "web_completion_request")
    started = Window.aware(datetime.fromisoformat(record["observed_at"])).astimezone(UTC)
    return started, digest([record["request_id"], "GET", scope.target_sha256, EMPTY, 200, started.isoformat()])


def read_verified(database, record, scope, pinned_key, *, now=None):
    """Read by an independently retained capture and administrator-pinned scope/public key."""
    require(isinstance(scope, StaticFileScope) and isinstance(pinned_key, Ed25519PublicKey),
            "web_completion_trust")
    started, binding = _binding(record, scope)
    moment = Window.aware(now) if now is not None else datetime.now(UTC)
    with closing(_connect(database, "ro")) as db:
        row = db.execute("SELECT substr(body,1,4097) FROM completion WHERE request_id=?",
                         (record["request_id"],)).fetchone()
    require(row is not None and type(row[0]) is bytes and len(row[0]) <= 4096, "web_completion_unavailable")
    receipt = CompletionReceipt.model_validate(decode(row[0]))
    require(receipt.request_id == record["request_id"] and receipt.request_sha256 == binding
            and receipt.scope == scope and receipt.body_sha256 == scope.file_sha256
            and receipt.bytes_sent == scope.file_bytes and started <= receipt.issued_at <= moment
            and moment < receipt.expires_at == started + MAX_AGE, "web_completion_binding")
    signature = base64.urlsafe_b64decode(receipt.signature + "==")
    require(base64.urlsafe_b64encode(signature).decode().rstrip("=") == receipt.signature,
            "web_completion_signature_encoding")
    pinned_key.verify(signature, proof_bytes(receipt))
    return receipt


def _connect(path, mode, *, initializing=False):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "web_completion_database")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=.2)
    try:
        if not initializing:
            require(db.execute("PRAGMA application_id").fetchone()[0] == APPLICATION_ID
                    and db.execute("PRAGMA user_version").fetchone()[0] == 1, "web_completion_database_type")
        return db
    except BaseException:
        db.close()
        raise


class CompletionSpool:
    """Separate, bounded SQLite spool. A failed transaction publishes no receipt."""

    def __init__(self, database, scopes, signing_key, *, max_records=1000):
        require(get_settings().app_environment in {"local", "test"}
                and isinstance(signing_key, Ed25519PrivateKey)
                and type(max_records) is int and 1 <= max_records <= 100000, "web_completion_config")
        scopes = tuple(scopes)
        require(0 < len(scopes) <= 1000 and all(isinstance(s, StaticFileScope) for s in scopes)
                and len({s.target_sha256 for s in scopes}) == len(scopes)
                and len({(s.tenant_id, s.server_id) for s in scopes}) == 1, "web_completion_scopes")
        self.database, self.key, self.maximum = Path(database), signing_key, max_records
        self.scopes = MappingProxyType({s.target_sha256: s for s in scopes})

    def initialize(self):
        # Explicit fresh file, following the existing OIDC receipt store convention.
        with os.fdopen(os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"):
            pass
        with closing(_connect(self.database, "rw", initializing=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(f"PRAGMA application_id={APPLICATION_ID}")
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE completion(request_id TEXT PRIMARY KEY, body BLOB NOT NULL) WITHOUT ROWID")

    def _save(self, record, size, body_sha256):
        scope = self.scopes[record["target_sha256"]]
        started, binding = _binding(record, scope)
        require(size == scope.file_bytes and body_sha256 == scope.file_sha256, "web_completion_file")
        with closing(_connect(self.database, "rw")) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            require(db.execute("SELECT COUNT(*) FROM completion").fetchone()[0] < self.maximum,
                    "web_completion_capacity")
            moment = datetime.now(UTC)
            require(started <= moment < started + MAX_AGE, "web_completion_stale")
            receipt = CompletionReceipt(request_id=record["request_id"], request_sha256=binding,
                scope=scope, bytes_sent=size, body_sha256=body_sha256, issued_at=moment,
                expires_at=started + MAX_AGE, signature="A" * 86)
            signature = base64.urlsafe_b64encode(self.key.sign(proof_bytes(receipt))).decode().rstrip("=")
            body = canonical(receipt.model_copy(update={"signature": signature}).model_dump(mode="json"))
            db.execute("INSERT INTO completion VALUES(?,?)", (receipt.request_id, body))


class TransportObservation:
    """Count body bytes only on successful direct, unencoded, declared-length h11 writes."""

    def __init__(self, scope, send, file, status, headers, trailers):
        cycle = getattr(send, "__self__", None)
        self.cycle = cycle
        try:
            local = ipaddress.ip_address(scope["server"][0]).is_loopback
        except (KeyError, TypeError, IndexError, ValueError):
            local = False
        self.active = (type(cycle) is RequestResponseCycle and cycle.scope is scope
                       and getattr(send, "__func__", None) is RequestResponseCycle.send
                       and local and scope.get("method") == "GET" and not scope.get("query_string") and status == 200
                       and trailers is False and file is not None)
        self.file, self.count, self.hash, self.final = file, 0, hashlib.sha256(), False
        if self.active:
            headers = [*cycle.default_headers, *headers]
            self.active = ([v for k, v in headers if k.lower() == b"content-length"]
                           == [str(file.file_bytes).encode("ascii")]
                           and not any(k.lower() in {b"transfer-encoding", b"content-encoding", b"content-range"}
                                       for k, _ in headers))

    def before(self):
        if self.active and (self.final or self.cycle.disconnected or self.cycle.transport.is_closing()):
            self.active = False

    def after(self, message):
        if not self.active:
            return
        if self.cycle.disconnected or self.cycle.transport.is_closing():
            self.active = False
            return
        kind = message["type"]
        if kind == "http.response.start":
            self.active = self.cycle.response_started and not self.cycle.response_complete
            return
        body, more = message.get("body", b""), message.get("more_body", False)
        if (kind != "http.response.body" or not isinstance(body, bytes) or type(more) is not bool
                or self.count + len(body) > self.file.file_bytes):
            self.active = False
            return
        self.count += len(body)
        self.hash.update(body)
        self.final = not more and self.cycle.response_complete

    def completed(self):
        return (self.active and self.final and self.count == self.file.file_bytes
                and self.hash.hexdigest() == self.file.file_sha256)
