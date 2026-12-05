import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.f1_lab.nginx_capture_link import KEYS, render, scope_key, verify_link
from scripts.f1_lab.web_response_completion import EMPTY, MAX_AGE, CompletionSpool, StaticFileScope


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(log, rows, *, newline=True):
    data = ("\n".join(json.dumps(r, sort_keys=True) for r in rows) + ("\n" if newline else "")).encode()
    log.write_bytes(data)
    return sha(data)


@pytest.fixture()
def lab(tmp_path):
    started = datetime.now(UTC) - timedelta(seconds=2)
    scope = StaticFileScope(tenant_id="test", server_id="loopback", target_sha256=sha(b"/base.css"),
                            file_sha256=sha(b"test"), file_bytes=4)
    key = Ed25519PrivateKey.generate()
    spool = CompletionSpool(tmp_path / "completion.db", [scope], key)
    spool.initialize()
    record = {"schema":"zt-web-request-capture-1", "request_id":"a"*32, "method":"GET",
              "target_sha256":scope.target_sha256, "body_sha256":EMPTY, "body_bytes":0, "body_complete":True,
              "status":200, "observed_at":started.isoformat(), "capture_state":"complete"}
    spool._save(record, 4, scope.file_sha256)
    row = {"v":1, "scope":scope_key("local-gateway", scope), "edge":"b"*32, "capture":record["request_id"],
           "asset":1, "get":1, "at":f"{(started + timedelta(seconds=1)).timestamp():.3f}",
           "sent":"4", "up_bytes":"4", "status":"200", "up_status":"200", "done":"OK"}
    kwargs = {"gateway":"local-gateway", "database":spool.database, "record":record,
              "scope":scope, "pinned_key":key.public_key()}
    return tmp_path / "journal", row, kwargs


def test_verification_reuses_signed_receipt_and_limits_output(lab):
    log,row,kwargs = lab
    denied = {**row, "edge":"c"*32, "capture":"", "status":"405", "up_status":"", "up_bytes":"", "sent":"0"}
    fingerprint = write(log, [denied,row])
    result = verify_link(log, fingerprint, row["edge"], **kwargs)
    assert result["gateway_request_id"] == row["edge"] and result["capture_id"] == row["capture"]
    assert result["server_bytes"] == 4 and result["file_sha256"] == sha(b"test")
    assert set(result) == {"schema","gateway_request_id","capture_id","scope_sha256","file_sha256","log_sha256","server_bytes"}


@pytest.mark.parametrize("change", [
    {"sent":"3"}, {"up_bytes":"3"}, {"done":""}, {"up_status":"503"}, {"status":"403"}, {"asset":0},
    {"get":0}, {"get":True}, {"capture":""}, {"capture":"d"*32}, {"scope":"d"*64}, {"status":200},
    {"v":True}, {"at":"0000000000.000"}, {"at":"9000000000.000"}, {"up_status":"200, 200"},
    {"at":"None"}, {"client_ip":"private field must not appear"}, {"sent":"04"}, {"up_bytes":""},
])
def test_missing_or_uncertain_facts_never_verify(lab, change):
    log,row,kwargs = lab
    with pytest.raises(ValueError):
        verify_link(log, write(log, [{**row, **change}]), row["edge"], **kwargs)


@pytest.mark.parametrize("change", [{"edge":"c"*32}, {"capture":"c"*32}, {}, {"capture":"", "status":"403"}])
def test_any_reuse_in_entire_closed_journal_is_rejected_even_after_normal_row(lab, change):
    log,row,kwargs = lab
    with pytest.raises(ValueError):
        verify_link(log, write(log, [row,{**row, **change}]), row["edge"], **kwargs)


@pytest.mark.parametrize("mode", ["wrong_key", "wrong_server", "wrong_gateway", "wrong_bytes",
                                  "changed_capture", "missing_capture", "expired", "missing_edge"])
def test_independent_bindings(lab, mode, monkeypatch):
    log,row,kwargs = lab
    edge = row["edge"]
    if mode == "wrong_key":
        kwargs["pinned_key"] = Ed25519PrivateKey.generate().public_key()
    if mode in {"wrong_server", "wrong_bytes"}:
        change = {"server_id":"other"} if mode == "wrong_server" else {"file_sha256":sha(b"else")}
        kwargs["scope"] = kwargs["scope"].model_copy(update=change)
    if mode == "wrong_gateway":
        kwargs["gateway"] = "other"
    if mode == "changed_capture":
        kwargs["record"] = {**kwargs["record"], "body_complete":False}
    if mode == "missing_capture":
        kwargs["database"] = log.with_suffix(".absent")
    if mode == "expired":
        moment = datetime.fromisoformat(kwargs["record"]["observed_at"]) + MAX_AGE
        monkeypatch.setattr("scripts.f1_lab.nginx_capture_link._now", lambda: moment)
    if mode == "missing_edge":
        edge = "d"*32
    with pytest.raises(ValueError):
        verify_link(log, write(log, [row]), edge, **kwargs)


@pytest.mark.parametrize("mode", ["missing_final_newline", "bad_digest", "duplicate_key", "extra_invalid_row"])
def test_only_complete_digest_pinned_schema_accepted(lab, mode):
    log,row,kwargs = lab
    fingerprint = write(log, [row], newline=mode != "missing_final_newline")
    if mode in ("duplicate_key", "extra_invalid_row"):
        data = log.read_bytes()
        data = data.replace(b"{",b'{"v":1,',1) if mode == "duplicate_key" else data + b"null\n"
        log.write_bytes(data)
        fingerprint = sha(data)
    with pytest.raises(ValueError):
        verify_link(log, "9"*64 if mode=="bad_digest" else fingerprint, row["edge"], **kwargs)


def test_configuration_is_explicit_local_and_has_no_sensitive_log_fields(lab):
    _,_,kwargs = lab
    config = render("owned", kwargs["scope"], "/base.css", 18080, 18081)
    assert "listen 127.0.0.1:18080" in config and "proxy_pass http://127.0.0.1:18081" in config
    log_format = config.split("log_format capture_link escape=json",1)[1].split(";",1)[0]
    assert '"$request_id"' in log_format and '"$capture_key"' in log_format and len(KEYS)==12
    assert all("$"+v not in log_format for v in ("request_uri","remote_addr","args","http_","request_body","upstream_addr"))
    assert "$http_x_capture_id" not in config and "proxy_hide_header X-Capture-Id;" in config
    with pytest.raises(ValueError):
        render("owned", kwargs["scope"], "/wrong.css", 18080, 18081)
    with pytest.raises(ValueError):
        render("owned", kwargs["scope"], "/base.css", 18080, 18080)
