import asyncio
import hashlib
import json
import logging
import sqlite3
import threading
from contextlib import closing
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import h11
import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from uvicorn.protocols.http.h11_impl import RequestResponseCycle

from scripts.f1_lab.operation_context import canonical
from scripts.f1_lab.web_capture_lab import LocalWebCaptureLab
from scripts.f1_lab.web_capture_transport import loopback_http
from scripts.f1_lab.web_request_capture import RequestCaptureMiddleware
from scripts.f1_lab.web_response_completion import (
    MAX_AGE,
    CompletionSpool,
    StaticFileScope,
    read_verified,
)

FILE = b"body { color: green }\n"
PATH = b"/base.css"
HEADERS = [(b"content-length", str(len(FILE)).encode())]


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def config(tmp_path):
    scope = StaticFileScope(tenant_id="local-tenant", server_id="local-http",
        target_sha256=sha(PATH), file_sha256=sha(FILE), file_bytes=len(FILE))
    key = Ed25519PrivateKey.generate()
    spool = CompletionSpool(tmp_path / "completion.sqlite", [scope], key)
    spool.initialize()
    return SimpleNamespace(scope=scope, key=key, spool=spool, database=spool.database)


def count(config):
    with closing(sqlite3.connect(config.database)) as db:
        return db.execute("SELECT COUNT(*) FROM completion").fetchone()[0]


def verified(config, record, **kwargs):
    return read_verified(config.database, record, config.scope, config.key.public_key(), **kwargs)


def test_real_loopback_server_completed_file_is_bound_to_persisted_request(tmp_path, config):
    lab = LocalWebCaptureLab(tmp_path / "lab", baseline=None, tenant_id=config.scope.tenant_id)
    actual_file = tmp_path / "base.css"
    actual_file.write_bytes(FILE)

    async def application(scope, receive, send):
        await receive()
        body = actual_file.read_bytes()
        await send({"type": "http.response.start", "status": 200, "headers": HEADERS})
        for first, part in enumerate([body[:3], body[3:]]):
            await send({"type": "http.response.body", "body": part, "more_body": first == 0})

    app = RequestCaptureMiddleware(application, lab.pipeline, completion_spool=config.spool)
    with loopback_http(app, http="h11") as base, httpx.Client(trust_env=False) as client:
        response = client.get(base + PATH.decode())
        assert response.status_code == 200 and response.content == FILE
    request_id = response.headers["x-capture-id"]
    record = json.loads((lab.pipeline.directory / (request_id + ".json")).read_bytes())
    assert record["context_state"] == "unavailable" and record["decision"] is None
    result = verified(config, record)
    assert result.request_id == response.headers["x-capture-id"]
    assert result.bytes_sent == len(FILE) and result.body_sha256 == sha(actual_file.read_bytes())
    assert result.scope == config.scope and result.method == "GET" and result.status == 200
    assert FILE not in config.database.read_bytes() and PATH not in config.database.read_bytes()
    for field in ("tenant_id", "server_id"):
        other = config.scope.model_copy(update={field: "other"})
        wrong_spool = CompletionSpool(config.database, [other], config.key)
        with pytest.raises(ValueError):
            RequestCaptureMiddleware(application, lab.pipeline, completion_spool=wrong_spool)


def test_real_loopback_disconnect_after_first_chunk_cannot_create_completion(config):
    captures, received = [], []
    finished = threading.Event()

    async def application(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": HEADERS})
        await send({"type": "http.response.body", "body": FILE[:3], "more_body": True})
        received.append((await asyncio.wait_for(receive(), 5))["type"])
        await send({"type": "http.response.body", "body": FILE[3:]})
        finished.set()

    app = RequestCaptureMiddleware(application, captures.append, completion_spool=config.spool)
    with loopback_http(app, http="h11") as base, httpx.Client(trust_env=False) as client:
        with client.stream("GET", base + PATH.decode()) as response:
            assert next(response.iter_raw(chunk_size=3)) == FILE[:3]
        assert finished.wait(5)
    assert received == ["http.disconnect"] and len(captures) == 1 and count(config) == 0


async def exercise(config, mode="ok", *, sink_error=False, enabled=True):
    method = "HEAD" if mode == "head" else "GET"
    query = b"v=1" if mode == "query" else b""
    scope = {"type": "http", "method": method, "raw_path": b"/other.css" if mode == "unknown" else PATH,
             "query_string": query, "headers": [],
             "client": ("127.0.0.1", 2020), "server": ("0.0.0.0" if mode == "nonlocal" else "127.0.0.1", 8080)}
    conn = h11.Connection(h11.SERVER)
    conn.receive_data(method.encode() + b" " + PATH + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
    conn.next_event()
    conn.next_event()
    writes, captures = [], []
    transport = SimpleNamespace(is_closing=lambda: False, write=writes.append, close=lambda: None)
    cycle = RequestResponseCycle(scope, conn, transport, SimpleNamespace(write_paused=False),
        logging.getLogger(__name__), logging.getLogger(__name__), False, [], asyncio.Event(), lambda: None)
    if mode == "server_encoding":
        cycle.default_headers = [(b"content-encoding", b"gzip")]
    headers = list(HEADERS)
    if mode in {"missing_length", "empty", "partial_status"}:
        headers = []
    if mode == "zero_length":
        headers = [(b"content-length", b"0")]
    if mode == "encoded":
        headers += [(b"content-encoding", b"gzip")]
    if mode == "duplicate_length":
        headers += HEADERS
    if mode == "range":
        headers += [(b"content-range", b"bytes 0-20/22")]

    def persist(capture):
        if sink_error:
            raise OSError()
        captures.append(capture.request_record())

    async def application(_, receive, send):
        await receive()
        status = {"partial_status": 206, "empty": 204, "denied": 403}.get(mode, 200)
        await send({"type": "http.response.start", "status": status, "headers": headers,
                    "trailers": mode == "trailers"})
        if mode == "no_final":
            await send({"type": "http.response.body", "body": FILE, "more_body": True})
            return
        if mode == "app_error":
            raise RuntimeError("application stopped")
        if mode == "disconnect":
            # Uvicorn can return successfully from send after a disconnect.
            cycle.disconnected = True
        if mode == "socket_error":
            def failed_write(_):
                raise ConnectionError("write interrupted")
            transport.write = failed_write
        if mode == "closing":
            transport.is_closing = lambda: True
        body = {"short": FILE[:-1], "long": FILE + b" ", "changed": b" " * len(FILE),
                "empty": b"", "head": b"", "zero_length": b""}.get(mode, FILE)
        try:
            await send({"type": "http.response.body", "body": body})
            if mode == "double_final":
                await send({"type": "http.response.body", "body": b""})
        except (h11.LocalProtocolError, RuntimeError, ConnectionError):
            pass  # A successful application return must not rehabilitate a failed write.
        if mode == "after_error":
            raise RuntimeError("after final body")

    async def receive():
        return {"type": "http.request", "body": b"x" if mode == "request_body" else b""}

    async def wrapped(message):
        await cycle.send(message)

    app = RequestCaptureMiddleware(application, persist, completion_spool=config.spool if enabled else None)
    if mode in {"app_error", "after_error"}:
        with pytest.raises(RuntimeError):
            await app(scope, receive, cycle.send)
    else:
        await app(scope, receive, wrapped if mode == "wrapped" else cycle.send)
    return captures, writes


@pytest.mark.parametrize("mode", ["short", "long", "no_final", "changed", "empty", "head",
    "partial_status", "encoded", "missing_length", "duplicate_length", "range", "request_body",
    "query", "disconnect", "closing", "socket_error", "double_final", "wrapped", "app_error", "after_error",
    "nonlocal", "server_encoding", "unknown", "denied", "zero_length", "trailers"])
def test_incomplete_or_out_of_scope_never_publishes(config, mode):
    captures, _ = asyncio.run(exercise(config, mode))
    assert len(captures) == 1 and count(config) == 0
    with pytest.raises(ValueError):
        verified(config, captures[0])


def test_request_persistence_failure_and_disabled_default(config):
    captures, writes = asyncio.run(exercise(config, sink_error=True))
    assert not captures and b"503" in writes[0] and count(config) == 0
    captures, writes = asyncio.run(exercise(config, enabled=False))
    assert captures[0]["status"] == 200 and FILE in writes and count(config) == 0


def test_retry_after_interruption_has_its_own_capture_and_only_one_completion(config):
    first, _ = asyncio.run(exercise(config, "no_final"))
    second, _ = asyncio.run(exercise(config))
    assert first[0]["request_id"] != second[0]["request_id"] and count(config) == 1
    with pytest.raises(ValueError):
        verified(config, first[0])
    assert verified(config, second[0]).request_id == second[0]["request_id"]


def test_failed_storage_leaves_http_and_capture_untouched(config):
    with closing(sqlite3.connect(config.database)) as db, db:
        db.execute("CREATE TRIGGER fail BEFORE INSERT ON completion BEGIN SELECT RAISE(ABORT,'offline'); END")
    captures, writes = asyncio.run(exercise(config))
    assert captures[0]["status"] == 200 and FILE in writes and count(config) == 0
    with pytest.raises(ValueError):
        verified(config, captures[0])


def test_full_store_preserves_the_first_record_and_next_http_response(config):
    config.spool = CompletionSpool(config.database, [config.scope], config.key, max_records=1)
    first, _ = asyncio.run(exercise(config))
    second, writes = asyncio.run(exercise(config))
    assert second[0]["status"] == 200 and FILE in writes and count(config) == 1
    assert verified(config, first[0]).request_id == first[0]["request_id"]
    with pytest.raises(ValueError):
        verified(config, second[0])


def test_misconfigured_database_is_neither_trusted_nor_written(config):
    with closing(sqlite3.connect(config.database)) as db, db:
        db.execute("PRAGMA application_id=123")
    records, writes = asyncio.run(exercise(config))
    assert records[0]["status"] == 200 and FILE in writes and count(config) == 0
    with pytest.raises(ValueError):
        verified(config, records[0])


def test_duplicate_does_not_refresh_receipt_and_delayed_retry_is_absent(config):
    captures, _ = asyncio.run(exercise(config))
    record = captures[0]
    first = verified(config, record)
    with pytest.raises(sqlite3.IntegrityError):
        config.spool._save(record, len(FILE), sha(FILE))
    assert verified(config, record) == first and count(config) == 1
    expired = {**record, "request_id": "0" * 32,
               "observed_at": (datetime.now(UTC) - MAX_AGE).isoformat()}
    with pytest.raises(ValueError):
        config.spool._save(expired, len(FILE), sha(FILE))
    assert count(config) == 1
    with pytest.raises(ValueError):
        verified(config, expired)


def test_verification_requires_separate_request_scope_freshness_and_public_key(config):
    captures, _ = asyncio.run(exercise(config))
    record = captures[0]
    receipt = verified(config, record)
    for field, other in {"request_id": "0" * 32, "method": "HEAD", "target_sha256": sha(b"/other"),
                         "status": 206, "body_sha256": sha(b"data"), "body_complete": False,
                         "observed_at": (receipt.issued_at - timedelta(seconds=2)).isoformat()}.items():
        with pytest.raises(ValueError):
            verified(config, {**record, field: other})
    for now in (receipt.issued_at - timedelta(microseconds=1), receipt.expires_at):
        with pytest.raises(ValueError):
            verified(config, record, now=now)
    for attr, value in {"server_id": "other", "tenant_id": "other",
                        "file_sha256": sha(b"else"), "file_bytes": len(FILE)+1}.items():
        with pytest.raises(ValueError):
            read_verified(config.database, record, config.scope.model_copy(update={attr: value}), config.key.public_key())
    with pytest.raises(InvalidSignature):
        read_verified(config.database, record, config.scope, Ed25519PrivateKey.generate().public_key())
    with closing(sqlite3.connect(config.database)) as db, db:
        tampered = receipt.model_copy(update={"issued_at": receipt.issued_at + timedelta(microseconds=1)})
        db.execute("UPDATE completion SET body=?", (canonical(tampered.model_dump(mode="json")),))
    with pytest.raises(InvalidSignature):
        verified(config, record)
