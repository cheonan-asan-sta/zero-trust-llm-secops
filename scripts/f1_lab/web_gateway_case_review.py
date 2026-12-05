"""Read-only incident annotation for an operator-installed, single-scope local gateway."""

import os
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from threading import BoundedSemaphore

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.config import get_settings
from app.models import EventAction, IncidentCase, SecurityEvent
from app.services.cases import CaseStore, _evidence_digest
from app.services.ocsf import get_ocsf_normalizer
from scripts.f1_lab.native_jsonl import decode
from scripts.f1_lab.nginx_capture_link import ID, scope_key, verified_id_pairs, verify_link
from scripts.f1_lab.web_evidence_ledger import bounded, require
from scripts.f1_lab.web_request_capture import WebCapturePipeline
from scripts.f1_lab.web_response_completion import MAX_AGE, StaticFileScope
from scripts.f1_lab.web_verified_context import digest

APP_ID = 0x5A544752
SHA = re.compile("[a-f0-9]{64}")
CASE = re.compile("case-[a-f0-9]{32}")
CAP = 1000
CASE_CAP = 8
INDEX_CAP = 65536


def source_event_id(gateway, scope, resource, capture):
    """The trusted source event producer calls this when assigning its new event ID."""
    require(
        isinstance(resource, str)
        and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", resource)
        and capture["method"] == "GET"
        and capture["target_sha256"] == scope.target_sha256
        and ID.fullmatch(capture["request_id"]),
        "case_gateway_source_binding",
    )
    return "gw-" + digest(
        [
            "local-gateway-source-1",
            scope_key(gateway, scope),
            resource,
            capture["request_id"],
            capture["method"],
            capture["observed_at"],
        ]
    )


class CaseGatewayReview:
    """One explicitly pinned scope. Registration is trusted in-process only, never an HTTP parameter."""

    def __init__(
        self,
        *,
        cases,
        pipeline=None,
        capture_directory=None,
        gateway,
        scope,
        resource,
        key,
        receipt_db,
        sealed_logs,
        claims_db,
    ):
        require(
            get_settings().app_environment in {"local", "test"}
            and type(cases) is CaseStore
            and isinstance(scope, StaticFileScope)
            and isinstance(key, Ed25519PublicKey)
            and isinstance(resource, str)
            and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", resource)
            and (
                (
                    isinstance(pipeline, WebCapturePipeline)
                    and capture_directory is None
                    and (pipeline.operator.tenant_id, pipeline.server_id)
                    == (scope.tenant_id, scope.server_id)
                )
                or (pipeline is None and capture_directory is not None)
            ),
            "case_gateway_config",
        )
        self.cases, self.pipeline, self.scope, self.gateway, self.resource, self.key = (
            cases,
            pipeline,
            scope,
            gateway,
            resource,
            key,
        )
        self.receipts, self.logs, self.claims = map(Path, (receipt_db, sealed_logs, claims_db))
        self.capture_directory = (
            pipeline.directory if pipeline is not None else Path(capture_directory)
        )
        require(
            self.capture_directory.is_dir() and not self.capture_directory.is_symlink(),
            "case_gateway_capture_directory",
        )
        require(self.logs.is_dir() and not self.logs.is_symlink(), "case_gateway_log_directory")
        self.root = digest(
            [
                "case-gateway-review-1",
                scope_key(gateway, scope),
                resource,
                key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                *[
                    os.path.normcase(str(p.resolve()))
                    for p in (self.receipts, self.logs, self.capture_directory, cases._path)
                ],
            ]
        )
        self.slot = BoundedSemaphore(1)
        if pipeline is None:
            # Reopen only a registry already bound by its live producer to this exact path and scope.
            self._connect("ro").close()

    def initialize(self):
        require(self.pipeline is not None, "case_gateway_live_producer_required")
        with os.fdopen(os.open(self.claims, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"):
            pass
        with closing(sqlite3.connect(self.claims)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("CREATE TABLE registry(scope TEXT NOT NULL)")
            db.execute("INSERT INTO registry VALUES(?)", (self.root,))
            db.execute(
                "CREATE TABLE claims(case_id TEXT, case_sha TEXT, event TEXT, source TEXT,"
                "stamp INTEGER, edge TEXT, capture TEXT, log TEXT, blocked INTEGER NOT NULL)"
            )
            db.execute("CREATE INDEX case_claims ON claims(case_id)")
            db.execute("CREATE TABLE batches(anchor TEXT PRIMARY KEY) WITHOUT ROWID")
            db.execute(
                "CREATE TABLE observed(anchor TEXT NOT NULL, edge TEXT NOT NULL, capture TEXT NOT NULL)"
            )
            db.execute("CREATE INDEX observed_edge ON observed(edge)")
            db.execute("CREATE INDEX observed_capture ON observed(capture)")
            db.execute("CREATE TABLE coverage(full INTEGER NOT NULL)")
            db.execute("INSERT INTO coverage VALUES(0)")

    def _connect(self, mode):
        require(
            self.claims.is_file() and not self.claims.is_symlink(), "case_gateway_claim_registry"
        )
        db = sqlite3.connect(
            self.claims.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=0.3
        )
        try:
            require(
                db.execute("PRAGMA application_id").fetchone() == (APP_ID,)
                and db.execute("SELECT scope FROM registry LIMIT 2").fetchall() == [(self.root,)],
                "case_gateway_claim_scope",
            )
            return db
        except BaseException:
            db.close()
            raise

    def _record(self, capture_id):
        require(
            isinstance(capture_id, str)
            and ID.fullmatch(capture_id)
            and (
                self.pipeline is None
                or (
                    (self.pipeline.operator.tenant_id, self.pipeline.server_id)
                    == (self.scope.tenant_id, self.scope.server_id)
                    and self.pipeline.directory == self.capture_directory
                )
            ),
            "case_gateway_capture_scope",
        )
        p = self.capture_directory / (capture_id + ".json")
        require(
            not self.capture_directory.is_symlink()
            and not p.is_symlink()
            and p.is_file()
            and 0 < p.stat().st_size <= 16384,
            "case_gateway_capture_file",
        )
        with p.open("rb") as f:
            raw = f.read(16385)
        require(len(raw) <= 16384, "case_gateway_capture_size")
        record = decode(raw)
        require(
            record["request_id"] == capture_id and record["source_kind"] == "local_asgi_projection",
            "case_gateway_capture_id",
        )
        return record

    def _proof(self, edge, capture, anchor):
        require(
            isinstance(anchor, str)
            and SHA.fullmatch(anchor)
            and self.logs.is_dir()
            and not self.logs.is_symlink(),
            "case_gateway_anchor",
        )
        return verify_link(
            self.logs / (anchor + ".jsonl"),
            anchor,
            edge,
            gateway=self.gateway,
            database=self.receipts,
            record=capture,
            scope=self.scope,
            pinned_key=self.key,
        )

    @bounded
    def index_batch(self, anchor):
        """Trusted ingestion of each complete independently anchored journal, even with no eligible case."""
        require(
            self.pipeline is not None
            and isinstance(anchor, str)
            and SHA.fullmatch(anchor)
            and self.logs.is_dir()
            and not self.logs.is_symlink(),
            "case_gateway_batch",
        )
        rows = verified_id_pairs(self.logs / (anchor + ".jsonl"), anchor, self.gateway, self.scope)
        with closing(self._connect("rw")) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT full FROM coverage").fetchall() != [(0,)]:
                return False
            if db.execute("SELECT 1 FROM batches WHERE anchor=?", (anchor,)).fetchone():
                return True
            total = db.execute("SELECT COUNT(*) FROM observed").fetchone()[0]
            if total + len(rows) > INDEX_CAP:
                db.execute("UPDATE coverage SET full=1")
                return False
            db.executemany("INSERT INTO observed VALUES(?,?,?)", ((anchor, e, c) for e, c in rows))
            db.execute("INSERT INTO batches VALUES(?)", (anchor,))
            return True

    @staticmethod
    def _unique(db, edge, capture, anchor):
        return db.execute("SELECT full FROM coverage").fetchall() == [(0,)] and db.execute(
            "SELECT anchor FROM observed WHERE edge=? OR capture=? LIMIT 2", (edge, capture)
        ).fetchall() == [(anchor,)]

    def _finding(self, case, event_id, source, stamp):
        require(
            isinstance(case, IncidentCase)
            and self.cases._integrity_ok
            and case.tenant_id == self.scope.tenant_id
            and case.evidence_sha256 == _evidence_digest(case.incident)
            and event_id in case.incident.event_ids
            and self.resource in case.incident.resource_ids,
            "case_gateway_case",
        )
        findings = {
            (f.resource_uid, f.source_sha256, f.time)
            for f in case.incident.finding_info_list
            if f.source_event_id == event_id
        }
        require(findings == {(self.resource, source, stamp)}, "case_gateway_finding")

    @bounded
    def register(self, case_id, original, *, edge_id, capture_id, log_sha256):
        """Trusted operator/source ingestion. No mutation of events, cases, decisions or policies."""
        require(
            get_settings().app_environment in {"local", "test"}
            and CASE.fullmatch(case_id)
            and isinstance(original, SecurityEvent)
            and original.action == EventAction.READ
            and original.resource.resource_id == self.resource,
            "case_gateway_read_event",
        )
        capture = self._record(capture_id)
        require(
            original.event_id == source_event_id(self.gateway, self.scope, self.resource, capture)
            and original.timestamp == datetime.fromisoformat(capture["observed_at"]),
            "case_gateway_original",
        )
        normal = get_ocsf_normalizer().normalize(original)
        case = self.cases.get(case_id, self.scope.tenant_id)
        self._finding(case, original.event_id, normal.provenance.source_sha256, normal.event.time)
        if not self.index_batch(log_sha256):
            return False
        self._proof(edge_id, capture, log_sha256)
        row = (
            case_id,
            case.evidence_sha256,
            original.event_id,
            normal.provenance.source_sha256,
            normal.event.time,
            edge_id,
            capture_id,
            log_sha256,
        )
        with closing(self._connect("rw")) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not self._unique(db, edge_id, capture_id, log_sha256):
                return False
            where = "event=? OR edge=? OR capture=?"
            lookup = (original.event_id, edge_id, capture_id)
            old = db.execute("SELECT * FROM claims WHERE " + where, lookup).fetchall()
            if old == [(*row, 0)]:
                return True
            if old:
                db.execute("UPDATE claims SET blocked=1 WHERE " + where, lookup)
            if any(entry[:-1] == row for entry in old):
                return False
            count = db.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
            case_rows = db.execute(
                "SELECT COUNT(*) FROM claims WHERE case_id=?", (case_id,)
            ).fetchone()[0]
            if count >= CAP or (not old and case_rows >= CASE_CAP):
                # Preserve an encountered conflict even if this full journal cannot admit the new row.
                return False
            db.execute("INSERT INTO claims VALUES(?,?,?,?,?,?,?,?,?)", (*row, int(bool(old))))
            return not old

    @bounded
    def observation(self, case, *, before_publish=None):
        require(
            get_settings().app_environment in {"local", "test"}
            and case.tenant_id == self.scope.tenant_id,
            "case_gateway_environment",
        )
        with closing(self._connect("ro")) as db:
            # Prevent registration of a conflicting association between lookup and proof publication.
            db.execute("BEGIN")
            try:
                rows = db.execute(
                    "SELECT * FROM claims WHERE case_id=? ORDER BY event LIMIT ?",
                    (case.case_id, CASE_CAP + 1),
                ).fetchall()
                require(0 < len(rows) <= CASE_CAP, "case_gateway_absent_or_full")
                verified, deadlines = [], []
                for cid, case_sha, event, source, stamp, edge, capture_id, anchor, blocked in rows:
                    count = db.execute(
                        "SELECT COUNT(*) FROM claims WHERE event=? OR edge=? OR capture=?",
                        (event, edge, capture_id),
                    ).fetchone()[0]
                    if blocked or count != 1 or not self._unique(db, edge, capture_id, anchor):
                        continue
                    try:
                        require(
                            cid == case.case_id and case.evidence_sha256 == case_sha,
                            "case_gateway_case_digest",
                        )
                        self._finding(case, event, source, stamp)
                        capture = self._record(capture_id)
                        started = datetime.fromisoformat(capture["observed_at"])
                        require(
                            event
                            == source_event_id(self.gateway, self.scope, self.resource, capture)
                            and int(started.timestamp() * 1000) == stamp,
                            "case_gateway_event_binding",
                        )
                        proof = self._proof(edge, capture, anchor)
                    except ValueError:
                        continue
                    deadlines.append(started + MAX_AGE)
                    verified.append(
                        {
                            "source_event_id": event,
                            "server_bytes": proof["server_bytes"],
                            "observation_sha256": digest(
                                ["case-gateway-1", cid, case_sha, event, source, proof]
                            ),
                        }
                    )
                if before_publish is not None:
                    before_publish()
                require(
                    verified and datetime.now(UTC) < min(deadlines), "case_gateway_no_fresh_link"
                )
                return {
                    "state": "verified_server_static_response"
                    if len(verified) == len(rows)
                    else "partially_verified",
                    "verified_request_count": len(verified),
                    "requests": verified,
                }
            finally:
                db.rollback()
