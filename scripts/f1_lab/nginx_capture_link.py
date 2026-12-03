"""Optional offline join of one trusted, closed NGINX journal with one existing signed receipt."""

import hashlib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from app.config import get_settings
from scripts.f1_lab.native_jsonl import scan
from scripts.f1_lab.web_evidence_ledger import LedgerUnavailable, bounded, require
from scripts.f1_lab.web_response_completion import StaticFileScope, read_verified
from scripts.f1_lab.web_verified_context import Window, digest

TEMPLATE = Path(__file__).resolve().parents[2] / "infra/f1-lab/nginx-capture-link.conf.template"
ID = re.compile("[a-f0-9]{32}")
KEYS = {"v", "scope", "edge", "capture", "at", "asset", "get", "done", "status", "up_status", "sent", "up_bytes"}
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

def _now():
    return datetime.now(UTC)


def scope_key(gateway, scope):
    require(isinstance(gateway, str) and re.fullmatch("[a-zA-Z0-9._-]{1,100}", gateway)
            and isinstance(scope, StaticFileScope), "nginx_link_scope")
    return digest(["zt-nginx-capture-link-1", gateway, scope.model_dump(mode="json")])


def render(gateway, scope, asset, front_port, upstream_port):
    """Generate only this standalone nonproduction localhost configuration."""
    require(get_settings().app_environment in {"local", "test"}, "nginx_link_local_only")
    key = scope_key(gateway, scope)
    require(isinstance(asset, str) and len(asset) <= 512 and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+", asset)
            and hashlib.sha256(asset.encode()).hexdigest() == scope.target_sha256, "nginx_link_asset")
    require(all(type(port) is int and 1024 <= port <= 65535 for port in (front_port, upstream_port))
            and front_port != upstream_port, "nginx_link_ports")
    values = {"__ASSET__": asset, "__SCOPE__": key,
              "__FRONT__": str(front_port), "__BACK__": str(upstream_port)}
    return re.sub("|".join(values), lambda m: values[m[0]], TEMPLATE.read_text(encoding="utf-8"))


def valid_row(row):
    # Reject an entire questionable batch, including truncated records. Denied rows can have no upstream.
    require(isinstance(row, dict) and set(row) == KEYS and type(row["v"]) is int and row["v"] == 1
            and all(isinstance(row[k], str) for k in KEYS - {"v", "asset", "get"})
            and all(type(row[k]) is int and row[k] in (0, 1) for k in ("asset", "get"))
            and re.fullmatch("[a-f0-9]{64}", row["scope"]) and ID.fullmatch(row["edge"])
            and (row["capture"] == "" or ID.fullmatch(row["capture"]))
            and re.fullmatch(r"[0-9]{10}\.[0-9]{3}", row["at"]) and row["done"] in ("OK", "")
            and re.fullmatch(r"[0-9]{3}", row["status"]) and re.fullmatch(r"[0-9]{3}|-?", row["up_status"])
            and re.fullmatch(r"[0-9]{1,12}", row["sent"]) and re.fullmatch(r"[0-9]{1,12}|-?", row["up_bytes"]),
            "nginx_link_shape")


def _scan_scope(log, pinned_sha256, expected, visit):
    require(get_settings().app_environment in {"local", "test"}, "nginx_link_local_only")
    log = Path(log)
    require(log.is_file() and not log.is_symlink() and 0 < log.stat().st_size <= 8*1024**2, "nginx_link_log")
    with log.open("rb") as stream:
        stream.seek(-1, 2)
        require(stream.read(1) == b"\n", "nginx_link_unclosed_line")
    def observe(line):
        require(line.error is None, "nginx_link_invalid_line")
        row = line.value
        valid_row(row)
        require(row["scope"] == expected, "nginx_link_scope")
        visit(row)

    scan(log, pinned_sha256, observe, max_row_bytes=1024, max_rows=32768)


@bounded
def verified_id_pairs(log, pinned_sha256, gateway, scope):
    """Return every ID pair only after validating a closed source, including denied/duplicated IDs."""
    pairs = []
    _scan_scope(log,pinned_sha256,scope_key(gateway,scope),lambda row:pairs.append((row["edge"],row["capture"])))
    return pairs


@bounded
def verify_link(log, pinned_sha256, edge_id, *, gateway, database, record, scope, pinned_key):
    """Verify in the supplied complete, separately anchored batch. No access or alert decision."""
    require(isinstance(edge_id, str) and ID.fullmatch(edge_id), "nginx_link_config")
    expected=scope_key(gateway,scope)
    seen_edge,seen_capture,match=set(),set(),[]

    def observe(row):
        require(row["edge"] not in seen_edge and (not row["capture"] or row["capture"] not in seen_capture),"nginx_link_ambiguous")
        seen_edge.add(row["edge"])
        if row["capture"]:
            seen_capture.add(row["capture"])
        if row["edge"] == edge_id:
            match.append(row)

    _scan_scope(log,pinned_sha256,expected,observe)
    require(len(match) == 1, "nginx_link_missing")
    row = match[0]
    require(row["capture"] == record["request_id"] and row["asset"] == row["get"] == 1 and row["done"] == "OK"
            and row["status"] == row["up_status"] == "200" and row["sent"] == row["up_bytes"] == str(scope.file_bytes),
            "nginx_link_incomplete")
    moment = _now()
    try:
        receipt = read_verified(database, record, scope, pinned_key, now=moment)
    except InvalidSignature:
        raise LedgerUnavailable("nginx_link_signature") from None
    # NGINX timestamps are truncated to milliseconds. Upstream receipt persistence can finish after edge logging.
    seconds, ms = row["at"].split(".")
    edge_time = EPOCH + timedelta(seconds=int(seconds), milliseconds=int(ms))
    started = Window.aware(datetime.fromisoformat(record["observed_at"]))
    require(started < edge_time + timedelta(milliseconds=1) and edge_time <= moment
            and edge_time < receipt.expires_at, "nginx_link_time")
    return {"schema": "zt-nginx-capture-link-result-1", "gateway_request_id": edge_id,
            "capture_id": receipt.request_id, "scope_sha256": expected, "log_sha256": pinned_sha256,
            "server_bytes": receipt.bytes_sent, "file_sha256": receipt.body_sha256}
