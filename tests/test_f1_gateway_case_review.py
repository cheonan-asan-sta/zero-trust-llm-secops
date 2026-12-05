import asyncio
import hashlib
import json
import secrets
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI

from app.config import get_settings
from app.models import CorrelationPolicy, DetectionPipelineResult
from app.services.cases import CaseStore, IncidentCaseService
from app.services.correlation import get_correlation_engine
from app.services.ocsf import get_ocsf_normalizer
from app.services.sigma import get_sigma_engine
from scripts.f1_lab.nginx_capture_link import scope_key
from scripts.f1_lab.web_capture_lab import LocalWebCaptureLab
from scripts.f1_lab.web_gateway_case_api import install
from scripts.f1_lab.web_gateway_case_review import CaseGatewayReview, source_event_id
from scripts.f1_lab.web_request_capture import Capture
from scripts.f1_lab.web_response_completion import EMPTY, MAX_AGE, CompletionSpool, StaticFileScope
from scripts.lab_gateway_case_demo import RESOURCE, owned_read


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add_case(store, event, tenant, other=None, extra=()):
    companion = owned_read(other or secrets.token_hex(16), event.timestamp, "owned-other-resource")
    pipes = []
    for original in (event, *extra, companion):
        normal = get_ocsf_normalizer().normalize(original)
        pipes.append(
            DetectionPipelineResult(
                normalized=normal, detection=get_sigma_engine().evaluate(normal)
            )
        )
    correlation = get_correlation_engine().correlate(
        pipes, tenant, CorrelationPolicy(minimum_repeated_events=2)
    )
    cases, _, _ = asyncio.run(
        IncidentCaseService(store).create_from_correlation(
            correlation, tenant, "test", "Owned case."
        )
    )
    (case,) = cases
    return case


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory):
    return LocalWebCaptureLab(
        tmp_path_factory.mktemp("gateway-cases") / "capture", baseline=None, tenant_id="tenant-a"
    ).pipeline


@pytest.fixture
def evidence(tmp_path, pipeline):
    gateway = "owned-front"
    scope = StaticFileScope(
        tenant_id="tenant-a",
        server_id="local-http",
        target_sha256=sha(b"/owned.css"),
        file_sha256=sha(b"test"),
        file_bytes=4,
    )
    started = datetime.now(UTC) - timedelta(seconds=2)
    rid, edge = secrets.token_hex(16), secrets.token_hex(16)
    capture = Capture(
        rid,
        "GET",
        scope.target_sha256,
        "/owned.css",
        EMPTY,
        0,
        True,
        "127.0.0.1",
        200,
        started,
        None,
        "complete",
    )
    pipeline(capture)
    record = capture.request_record()
    key = Ed25519PrivateKey.generate()
    spool = CompletionSpool(tmp_path / "completion.db", [scope], key)
    spool.initialize()
    spool._save(record, 4, scope.file_sha256)
    logs = tmp_path / "logs"
    logs.mkdir()
    row = {
        "v": 1,
        "scope": scope_key(gateway, scope),
        "edge": edge,
        "capture": rid,
        "asset": 1,
        "get": 1,
        "done": "OK",
        "status": "200",
        "up_status": "200",
        "sent": "4",
        "up_bytes": "4",
        "at": f"{(started + timedelta(seconds=1)).timestamp():.3f}",
    }
    raw = (json.dumps(row) + "\n").encode()
    anchor = sha(raw)
    (logs / (anchor + ".jsonl")).write_bytes(raw)
    store = CaseStore(tmp_path / "case.jsonl")
    event = owned_read(source_event_id(gateway, scope, RESOURCE, record), started)
    case = add_case(store, event, scope.tenant_id)
    config = {
        "cases": store,
        "pipeline": pipeline,
        "gateway": gateway,
        "scope": scope,
        "resource": RESOURCE,
        "key": key.public_key(),
        "receipt_db": spool.database,
        "sealed_logs": logs,
        "claims_db": tmp_path / "claims.db",
    }
    review = CaseGatewayReview(**config)
    review.initialize()
    args = {"edge_id": edge, "capture_id": rid, "log_sha256": anchor}
    return SimpleNamespace(
        spool=spool,
        review=review,
        case=case,
        event=event,
        record=record,
        config=config,
        args=args,
        raw=raw,
        row=row,
    )


def register(lab):
    return lab.review.register(lab.case.case_id, lab.event, **lab.args)


def test_exact_request_and_case_digest_rechecked_after_reopening(evidence):
    e = evidence
    with pytest.raises(ValueError):
        e.review.observation(e.case)
    assert register(e) and register(e)
    proof = CaseGatewayReview(**e.config).observation(e.case)
    assert (
        proof["state"] == "verified_server_static_response" and proof["verified_request_count"] == 1
    )
    (request,) = proof["requests"]
    assert (
        request["server_bytes"] == 4
        and request["source_event_id"] == e.event.event_id
        and len(request["observation_sha256"]) == 64
    )
    assert set(request) == {"source_event_id", "server_bytes", "observation_sha256"}


def test_fresh_process_can_read_with_pinned_spools_and_only_public_key(evidence):
    e = evidence
    assert register(e)
    c = e.config
    inputs = {
        "case_id": e.case.case_id,
        "cases": str(c["cases"]._path),
        "capture_directory": str(c["pipeline"].directory),
        "gateway": c["gateway"],
        "scope": c["scope"].model_dump(mode="json"),
        "resource": c["resource"],
        "key": c["key"].public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
        **{k: str(c[k]) for k in ("receipt_db", "sealed_logs", "claims_db")},
    }
    program = """import sys,json
from pathlib import Path
from app.services.cases import CaseStore
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from scripts.f1_lab.web_gateway_case_review import CaseGatewayReview
from scripts.f1_lab.web_response_completion import StaticFileScope
c=json.load(sys.stdin)
cid=c.pop("case_id")
c["cases"]=CaseStore(Path(c["cases"]))
c["key"]=Ed25519PublicKey.from_public_bytes(bytes.fromhex(c["key"]))
c["scope"]=StaticFileScope.model_validate(c["scope"])
r=CaseGatewayReview(**c)
print(r.observation(c["cases"].get(cid,c["scope"].tenant_id))["verified_request_count"])
"""
    child = subprocess.run(
        [sys.executable, "-c", program],
        input=json.dumps(inputs),
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )
    assert child.stdout.strip() == "1"


@pytest.mark.parametrize(
    "mode",
    [
        "source_id",
        "altered_event",
        "event_resource",
        "action",
        "timestamp",
        "edge",
        "capture",
        "other_case",
        "other_tenant",
        "case_digest",
        "other_log",
    ],
)
def test_local_registration_cannot_substitute_context(evidence, mode):
    e = evidence
    event, case, args = e.event, e.case, dict(e.args)
    if mode == "source_id":
        event = event.model_copy(update={"event_id": "other"})
    if mode == "altered_event":
        event = event.model_copy(
            update={"user": event.user.model_copy(update={"department": "different"})}
        )
    if mode == "event_resource":
        event = event.model_copy(
            update={"resource": event.resource.model_copy(update={"resource_id": "else"})}
        )
    if mode == "action":
        event = event.model_copy(update={"action": "DOWNLOAD"})
    if mode == "timestamp":
        event = event.model_copy(update={"timestamp": event.timestamp + timedelta(milliseconds=1)})
    if mode == "edge":
        args["edge_id"] = "d" * 32
    if mode == "capture":
        args["capture_id"] = "d" * 32
    if mode == "other_log":
        args["log_sha256"] = "c" * 64
    if mode == "other_tenant":
        case = add_case(e.config["cases"], event, "tenant-b")
    if mode == "other_case":
        case = add_case(
            e.config["cases"], event.model_copy(update={"event_id": "other"}), "tenant-a"
        )
    if mode == "case_digest":
        case = case.model_copy(update={"evidence_sha256": "c" * 64})
        e.config["cases"]._records[(case.tenant_id, case.case_id)] = case
    with pytest.raises(ValueError):
        e.review.register(case.case_id, event, **args)


@pytest.mark.parametrize(
    "mode",
    [
        "tenant",
        "server",
        "different_gateway",
        "resource",
        "key",
        "spool",
        "changed_method",
        "stale",
        "journal_changed",
        "bad_case_root",
        "blocked_capture_store",
    ],
)
def test_reader_requires_every_live_binding(evidence, mode, monkeypatch):
    e = evidence
    assert register(e)
    config = dict(e.config)
    if mode in ("tenant", "server"):
        config["scope"] = config["scope"].model_copy(
            update={("tenant_id" if mode == "tenant" else "server_id"): "other"}
        )
    if mode == "different_gateway":
        config["gateway"] = "other"
    if mode == "resource":
        config["resource"] = "other"
    if mode == "key":
        config["key"] = Ed25519PrivateKey.generate().public_key()
    if mode == "spool":
        config["receipt_db"] = config["receipt_db"].with_name("wrong.db")
    if mode == "changed_method":
        p = config["pipeline"].directory / (e.args["capture_id"] + ".json")
        doc = json.loads(p.read_bytes())
        p.write_text(json.dumps({**doc, "method": "HEAD"}))
    if mode == "stale":
        monkeypatch.setattr(
            "scripts.f1_lab.nginx_capture_link._now", lambda: e.event.timestamp + MAX_AGE
        )
    if mode == "journal_changed":
        (config["sealed_logs"] / (e.args["log_sha256"] + ".jsonl")).write_bytes(e.raw * 2)
    if mode == "bad_case_root":
        monkeypatch.setattr(config["cases"], "_integrity_ok", False)
    if mode == "blocked_capture_store":
        config["claims_db"] = config["claims_db"].with_name("unconfigured.db")
    with pytest.raises(ValueError):
        CaseGatewayReview(**config).observation(e.case)


def test_reusing_same_request_for_second_case_durably_blocks_both(evidence):
    e = evidence
    assert register(e)
    second = add_case(e.config["cases"], e.event, e.config["scope"].tenant_id)
    assert second.case_id != e.case.case_id
    assert not e.review.register(second.case_id, e.event, **e.args)
    assert not register(e)
    for case in (e.case, second):
        with pytest.raises(ValueError):
            CaseGatewayReview(**e.config).observation(case)


def test_distinct_requests_in_one_case_remain_separate_when_one_becomes_ambiguous(evidence):
    e = evidence
    scope = e.config["scope"]
    rid, edge = secrets.token_hex(16), secrets.token_hex(16)
    stamp = e.event.timestamp + timedelta(milliseconds=2)
    capture = Capture(
        rid,
        "GET",
        scope.target_sha256,
        "/owned.css",
        EMPTY,
        0,
        True,
        "127.0.0.1",
        200,
        stamp,
        None,
        "complete",
    )
    e.config["pipeline"](capture)
    record = capture.request_record()
    e.spool._save(record, 4, scope.file_sha256)
    event = owned_read(source_event_id(e.config["gateway"], scope, RESOURCE, record), stamp)
    case = add_case(e.config["cases"], e.event, scope.tenant_id, extra=[event])
    row = {**e.row, "edge": edge, "capture": rid}
    raw = (json.dumps(row) + "\n").encode()
    anchor = sha(raw)
    (e.config["sealed_logs"] / (anchor + ".jsonl")).write_bytes(raw)
    assert e.review.register(case.case_id, e.event, **e.args)
    assert e.review.register(case.case_id, event, edge_id=edge, capture_id=rid, log_sha256=anchor)
    assert e.review.observation(case)["verified_request_count"] == 2
    denied = {**row, "capture": "", "up_status": "", "up_bytes": "", "sent": "0", "status": "403"}
    raw = (json.dumps(denied) + "\n").encode()
    (e.config["sealed_logs"] / (sha(raw) + ".jsonl")).write_bytes(raw)
    assert e.review.index_batch(sha(raw))
    result = e.review.observation(case)
    assert result["state"] == "partially_verified" and result["verified_request_count"] == 1
    assert result["requests"][0]["source_event_id"] == e.event.event_id


@pytest.mark.parametrize("mode", ["same_edge", "same_capture"])
def test_same_identifier_in_distinct_valid_batch_is_ambiguous(evidence, mode):
    e = evidence
    assert register(e)
    second = {**e.row}
    args = dict(e.args)
    if mode == "same_capture":
        args["edge_id"] = second["edge"] = secrets.token_hex(16)
    # Another sealed batch can contain the same pair plus a disjoint denial.
    denied = {
        **e.row,
        "edge": secrets.token_hex(16),
        "capture": "",
        "asset": 0,
        "status": "403",
        "up_status": "",
        "up_bytes": "",
        "sent": "0",
    }
    raw = (json.dumps(second) + "\n" + json.dumps(denied) + "\n").encode()
    args["log_sha256"] = sha(raw)
    (e.config["sealed_logs"] / (sha(raw) + ".jsonl")).write_bytes(raw)
    assert not e.review.register(e.case.case_id, e.event, **args)
    with pytest.raises(ValueError):
        e.review.observation(e.case)


@pytest.mark.parametrize(
    "kind", ["denied_gateway_id", "unattached_capture_id", "duplicate_inside_new_batch", "full"]
)
def test_index_covers_rows_with_no_case_and_reopens_conservatively(evidence, kind, monkeypatch):
    e = evidence
    assert register(e)
    if kind == "full":
        monkeypatch.setattr("scripts.f1_lab.web_gateway_case_review.INDEX_CAP", 1)
    row = {
        **e.row,
        "edge": secrets.token_hex(16),
        "capture": "",
        "status": "403",
        "sent": "0",
        "up_bytes": "",
        "up_status": "",
    }
    if kind in ("denied_gateway_id", "duplicate_inside_new_batch"):
        row["edge"] = e.row["edge"]
    if kind == "unattached_capture_id":
        row["capture"] = e.row["capture"]
    data = (json.dumps(row) + "\n").encode() * (2 if kind == "duplicate_inside_new_batch" else 1)
    anchor = sha(data)
    (e.config["sealed_logs"] / (anchor + ".jsonl")).write_bytes(data)
    assert e.review.index_batch(anchor) == (kind != "full")
    with pytest.raises(ValueError):
        CaseGatewayReview(**e.config).observation(e.case)


def call(app, path, headers, *, peer="127.0.0.1"):
    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(peer, 10001)),
            base_url="http://127.0.0.1",
        ) as c:
            return await c.get(path, headers=headers)

    return asyncio.run(send())


@pytest.mark.parametrize(
    ("mode", "status"),
    [
        ("analyst", 200),
        ("expired", 200),
        ("busy", 200),
        ("no_key", 401),
        ("viewer", 403),
        ("disabled", 403),
        ("tenant", 404),
        ("nonlocal", 404),
        ("wrong_case", 404),
        ("query", 422),
        ("store_swapped", 404),
    ],
)
def test_authenticated_optional_case_endpoint_only(evidence, monkeypatch, mode, status):
    e = evidence
    assert register(e)
    app = FastAPI()
    current = [e.config["cases"]]
    path = "/cases/" + e.case.case_id + "/web-gateway-observation"
    assert call(app, path, {}).status_code == 404
    install(app, e.review, lambda: current[0])
    key = secrets.token_urlsafe(32)
    monkeypatch.setenv("AUTH_MODE", "disabled" if mode == "disabled" else "api_key")
    monkeypatch.setenv("API_KEY_SHA256", sha(key.encode()))
    monkeypatch.setenv("API_KEY_SUBJECT", "case-reader")
    monkeypatch.setenv("API_KEY_TENANT_ID", "tenant-b" if mode == "tenant" else "tenant-a")
    monkeypatch.setenv("API_KEY_ROLES", "viewer" if mode == "viewer" else "analyst")
    get_settings.cache_clear()
    try:
        if mode == "wrong_case":
            path = "/cases/case-" + "f" * 32 + "/web-gateway-observation"
        if mode == "query":
            path += "?capture_id=do-not-accept"
        if mode == "store_swapped":
            current[0] = None
        if mode == "expired":
            monkeypatch.setattr(
                "scripts.f1_lab.nginx_capture_link._now", lambda: e.event.timestamp + MAX_AGE
            )
        if mode == "busy":
            assert e.review.slot.acquire(blocking=False)
        resp = call(
            app,
            path,
            {} if mode == "no_key" else {"X-API-Key": key},
            peer="192.0.2.1" if mode == "nonlocal" else "127.0.0.1",
        )
        assert resp.status_code == status
        if status == 200:
            assert resp.headers["cache-control"] == "no-store"
            assert resp.json()["observation"]["state"] == (
                "unverified" if mode in {"expired", "busy"} else "verified_server_static_response"
            )
    finally:
        if mode == "busy":
            e.review.slot.release()
        get_settings.cache_clear()
