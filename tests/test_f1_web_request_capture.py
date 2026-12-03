import asyncio
import base64
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest

from app.security import Principal, Role
from scripts.f1_lab.operation_refinement import OperationRefinement
from scripts.f1_lab.vpn_context import PROFILE
from scripts.f1_lab.web_capture_lab import ALLOW_PATH, DENY_PATH, LocalWebCaptureLab
from scripts.f1_lab.web_capture_transport import loopback_http
from scripts.f1_lab.web_evidence_ledger import LedgerUnavailable
from scripts.f1_lab.web_parameter_reference import (
    observes_encoded_target,
    observes_parameter_reference,
)
from scripts.f1_lab.web_request_capture import RequestCaptureMiddleware
from scripts.f1_lab.web_residual import WebResidualRefinement


def baseline(score=.02):
    return WebResidualRefinement(OperationRefinement(SimpleNamespace(probability=lambda _:score),
        SimpleNamespace(profile=PROFILE,probability=lambda _:.98)))


def target(path=ALLOW_PATH,argv=None):
    value = base64.b64encode(json.dumps(argv or ['cat','/tmp/example']).encode()).decode()
    return path+'?parameters='+quote(value,safe='')


def receipts(lab):
    return [json.loads(p.read_bytes()) for p in (lab.directory/'captures').glob('*.json')]


def request(lab,method='POST',url=None,body=b'example',headers=None):
    async def call():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=lab.app,client=('127.0.0.1',12345)),base_url='http://local.test',trust_env=False) as client:
            return await client.request(method,url or target(),content=body,
                headers=headers if headers is not None else {'X-API-Key':lab.api_key})
    return asyncio.run(call())


@pytest.mark.parametrize(("method", "url", "expected"), [
    ("GET", "/catalog?next=../guide", True),
    ("GET", "/catalog?next=../guide.pdf", False),
    ("GET", "/catalog?next=../guide%3Fp%3D2", False),
    ("GET", "/catalog?edition=../guide.pdf", True),
    ("GET", "/catalog?edition=..%252Fguide.pdf", True),
    ("GET", "/catalog?file=https%3A%2F%2Fexample.invalid%2F..%2Fguide", False),
    ("GET", "/catalog?file=//example.invalid/../guide", False),
    ("GET", "/catalog?file=ordinary-guide", False),
    ("HEAD", "/catalog?edition=../guide", False),
    ("POST", "/catalog?edition=../guide", False),
    ("GET", "/catalog?edition=../guide&" + "x=1&" * 80, False),
    ("GET", "/" * 16385, False),
    ("GET", None, False),
])
def test_parameter_reference_review_shapes(method, url, expected):
    assert observes_parameter_reference(method, url) is expected


@pytest.mark.parametrize(("method", "target_url", "expected"), [
    ("GET", "/catalog?fields=one%1Ftwo", True),
    ("HEAD", "/catalog?fields=one%251Ftwo", True),
    ("GET", "/catalog?fields=one%09two", False),
    ("GET", "/catalog?fields=%FF%1F", False),
    ("GET", "/catalog?fields=%25", False),
    ("HEAD", "/catalog?fields=%XX%1F", False),
    ("POST", "/events/12%253A30", True),
    ("GET", "/events/12%253A30", False),
    ("POST", "/events/%257B%257D", False),
    ("GET", "/catalog?fields=%50%4B%03%04", False),
    ("GET", "/catalog?fields=one%1Ftwo&" + "k=1&"*64, False),
    ("GET", None, False),
])
def test_encoded_target_review_shapes(method, target_url, expected):
    assert observes_encoded_target(method, target_url) is expected


@pytest.mark.parametrize(("enabled", "body", "expected"), [(True, b"", True), (False, b"", False),
                                                            (True, b"sample", False)])
def test_optional_encoding_review_retains_neither_text_nor_permissions(tmp_path, enabled, body, expected):
    lab = LocalWebCaptureLab(tmp_path/'lab', baseline(), observe_encoded_targets=enabled)
    private = "example-private-fields"
    result = request(lab, method='GET', url=ALLOW_PATH+'?fields='+private+'%1Ftwo', headers={}, body=body)
    assert result.status_code == 401 and lab.executions == 0
    row, = receipts(lab)
    assert row.get('target_encoding_review') == ('encoded_target_v1' if expected else None)
    assert row['decision'] is None and private not in json.dumps(row)


@pytest.mark.parametrize("enabled", [False, True])
def test_optional_parameter_shape_is_private_and_preserves_authentication(tmp_path, enabled):
    lab = LocalWebCaptureLab(tmp_path/'lab', baseline(), observe_parameter_references=enabled)
    marker = 'guide-ref-private'
    result = request(lab, method='GET', url=ALLOW_PATH+'?edition=../'+marker, headers={})
    assert result.status_code == 401 and lab.executions == 0
    row, = receipts(lab)
    assert row.get('parameter_reference_review') == ('relative_parent_v1' if enabled else None)
    assert row['decision'] is None and row['context_state'] == 'unavailable'
    assert marker not in json.dumps(row) and 'edition' not in json.dumps(row)


def test_incomplete_request_has_no_parameter_shape(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab', baseline(), observe_parameter_references=True, max_body_bytes=2)
    assert request(lab, method='GET', url=ALLOW_PATH+'?edition=../guide', body=b'long').status_code == 413
    row, = receipts(lab)
    assert 'parameter_reference_review' not in row and not row['body_complete']


@pytest.mark.parametrize('body',[b'',b'hello',b'\x00\xff\xfe\x10',b'private-body-value-987'])
def test_actual_request_bytes_and_server_auth_are_bound_without_invented_mfa(tmp_path,body):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    result = request(lab,body=body)
    assert result.status_code == 200 and result.json()['body_sha256'] == hashlib.sha256(body).hexdigest()
    row = receipts(lab)[0]
    assert row['body_complete'] and row['body_bytes'] == len(body) and row['body_sha256'] == hashlib.sha256(body).hexdigest()
    assert row['context_state'] == 'review'  # API-key authentication did not perform MFA.
    assert row['decision']['review'] and not row['decision']['verified_adverse']
    assert row['request_id'] == result.headers['x-capture-id']
    text = ''.join(p.read_text() for p in (lab.directory/'captures').glob('*.json'))
    assert lab.api_key not in text and 'private-body-value-987' not in text


@pytest.mark.parametrize('headers',[{}, {'X-API-Key':'incorrect','X-User':'web-user','X-Session':'forged'},
    [('X-API-Key','incorrect'),('X-API-Key','another')]])
def test_failed_authentication_does_not_fabricate_identity_or_execution(tmp_path,headers):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    result = request(lab,headers=headers)
    assert result.status_code == 401 and lab.executions == 0
    row = receipts(lab)[0]
    assert row['body_complete'] and row['context_state'] == 'unavailable' and row['decision'] is None
    assert 'identity_sha256' not in row


def test_client_request_session_identity_and_forwarded_headers_cannot_replace_server_context(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    headers = {'X-API-Key':lab.api_key,'X-Request-ID':'attacker-chosen-id','X-User':'admin',
        'X-Tenant':'other','X-Session':'forged','X-Session-Version':'999','X-Forwarded-For':'203.0.113.9'}
    first,second = request(lab,headers=headers),request(lab,headers=headers)
    rows = receipts(lab)
    assert first.status_code == second.status_code == 200
    assert len({r['request_id'] for r in rows}) == 2
    assert all(r['request_id'] != headers['X-Request-ID'] and r['context_state'] == 'review' for r in rows)
    assert len({r['identity_sha256'] for r in rows}) == 1


def test_real_policy_denial_prevents_child_and_denial_bypass_is_detected_only_in_fault_lab(tmp_path):
    normal = LocalWebCaptureLab(tmp_path/'normal',baseline())
    assert request(normal,url=target(DENY_PATH)).status_code == 403 and normal.executions == 0
    assert not receipts(normal)[0]['decision']['verified_adverse']
    faulty = LocalWebCaptureLab(tmp_path/'fault',baseline(),fault_denied_execution=True)
    assert request(faulty,url=target(DENY_PATH)).status_code == 200 and faulty.executions == 1
    row = receipts(faulty)[0]
    assert row['decision']['verified_adverse'] and row['decision']['alert'] and row['context_state'] == 'adverse'


def test_client_encoded_command_is_not_used_as_a_subprocess_command(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    marker = tmp_path/'must-not-exist'
    assert request(lab,url=target(argv=['touch',str(marker)])).status_code == 200
    assert lab.executions == 1 and not marker.exists()


def test_empty_body_is_hashed_only_when_actually_complete_and_overlimit_never_executes(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline(),max_body_bytes=4)
    assert request(lab,body=b'12345').status_code == 413 and lab.executions == 0
    row = receipts(lab)[0]
    assert not row['body_complete'] and row['body_sha256'] is None and row['capture_state'] == 'body_limit'


def test_revoked_local_service_session_cannot_be_replaced_with_client_headers(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    lab.revoke_session()
    result = request(lab,headers={'X-API-Key':lab.api_key,'X-Session':'new-session'})
    assert result.status_code == 401 and lab.executions == 0
    assert receipts(lab)[0]['decision'] is None


def test_later_normal_context_does_not_lower_existing_model_alarm(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline(.99))
    assert request(lab).status_code == 200
    decision = receipts(lab)[0]['decision']
    assert decision['alert'] and decision['score'] == .99


def test_spool_failure_changes_http_ack_to_503_without_claiming_action_rollback(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline(),max_records=1)
    assert request(lab).status_code == 200
    assert request(lab).status_code == 503
    assert len(receipts(lab)) == 1  # No fabricated receipt for an unacknowledged capture.


async def raw_asgi(messages, *, target_bytes=b'/a?b=1', max_chunks=10, wait=False,
                   response_status=200, response_headers=()):
    captures,sent,seen = [],[],[]
    async def application(scope,receive,send):
        while True:
            item = await receive()
            seen.append(item['body'])
            if not item.get('more_body',False): break
        await send({'type':'http.response.start','status':response_status,'headers':iter(response_headers)})
        await send({'type':'http.response.body','body':b'ok'})
    values = iter(messages)
    async def receive():
        if wait: await asyncio.sleep(.05)
        item = next(values)
        if isinstance(item, ConnectionError):
            raise item
        return item
    async def send(message): sent.append(message)
    path,_,query = target_bytes.partition(b'?')
    app = RequestCaptureMiddleware(application,captures.append,max_chunks=max_chunks,receive_seconds=.01 if wait else 5.)
    await app({'type':'http','method':'POST','raw_path':path,'query_string':query,'client':('127.0.0.1',20),'headers':[]},receive,send)
    return captures,sent,seen


def test_chunked_body_is_forwarded_unchanged_and_hashed_as_one_request():
    captures,sent,seen = asyncio.run(raw_asgi([{'type':'http.request','body':b'ab','more_body':True},
        {'type':'http.request','body':b'\x00cd','more_body':False}]))
    assert seen == [b'ab',b'\x00cd'] and sent[0]['status'] == 200
    assert captures[0].body_complete and captures[0].body_sha256 == hashlib.sha256(b'ab\x00cd').hexdigest()


@pytest.mark.parametrize('messages,kwargs,state,status', [
    ([{'type':'http.request','body':b'partial','more_body':True},{'type':'http.disconnect'}],{},'disconnected',400),
    ([{'type':'http.request','body':b'','more_body':True}]*2,{'max_chunks':2},'chunk_limit',413),
    ([{'type':'http.request','body':'not-bytes'}],{},'invalid_body_stream',400),
    ([{}],{},'invalid_body_stream',400),
    ([None],{},'invalid_body_stream',400),
    ([{'type':'http.request','body':b'','more_body':'false'}],{},'invalid_body_stream',400),
    ([{'type':'http.request','body':b'','more_body':False}],{'wait':True},'body_timeout',408),
])
def test_missing_truncated_or_invalid_stream_never_creates_a_complete_empty_body(messages,kwargs,state,status):
    captures,sent,seen = asyncio.run(raw_asgi(messages,**kwargs))
    assert not seen and sent[0]['status'] == status
    assert captures[0].capture_state == state and captures[0].body_sha256 is None and not captures[0].body_complete


def test_connection_reset_preserves_only_the_incomplete_body_receipt():
    captures,sent,seen = asyncio.run(raw_asgi([
        {'type':'http.request','body':b'partial','more_body':True},
        ConnectionResetError('private transport detail'),
    ]))
    assert not seen and sent[0]['status'] == 400
    assert b'private transport detail' not in sent[-1]['body']
    assert len(captures) == 1 and captures[0].capture_state == 'disconnected'
    assert captures[0].body_bytes == 7 and not captures[0].body_complete
    assert captures[0].body_sha256 is None


@pytest.mark.parametrize('path',[b'/a"x',b'/a\r\nx',b'/\xff',b'/'+b'x'*16385])
def test_raw_target_ambiguity_is_not_silently_rewritten(path):
    captures,sent,seen = asyncio.run(raw_asgi([{'type':'http.request','body':b'','more_body':False}],target_bytes=path))
    assert not seen and sent[0]['status'] == 400 and captures[0].raw_target is None


def test_actual_loopback_http_transport_captures_bytes_and_leaves_no_listener(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    with loopback_http(lab.app) as url:
        with httpx.Client(base_url=url,timeout=5,trust_env=False) as client:
            result = client.post(target(),content=b'actual-loopback-bytes',headers={'X-API-Key':lab.api_key})
        assert result.status_code == 200 and lab.executions == 1
    assert receipts(lab)[0]['body_sha256'] == hashlib.sha256(b'actual-loopback-bytes').hexdigest()


def test_local_only_capture_rejects_production_configuration(tmp_path,monkeypatch):
    monkeypatch.setattr('scripts.f1_lab.web_capture_lab.get_settings',lambda:SimpleNamespace(app_environment='production'))
    with pytest.raises(LedgerUnavailable,match='local_only'):
        LocalWebCaptureLab(tmp_path/'no-app',baseline())


def test_only_scoped_collector_can_read_detached_request_for_review(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab',baseline())
    result = request(lab)
    request_id = result.headers['x-capture-id']
    captured = lab.pipeline.request_for(request_id,lab.operator)
    captured.body_sha256 = 'b'*64
    assert lab.pipeline.request_for(request_id,lab.operator).body_sha256 != captured.body_sha256
    wrong = Principal('other-operator','capture-lab',frozenset({Role.ADMIN}),'api_key')
    with pytest.raises(ValueError,match='operator'):
        lab.pipeline.request_for(request_id,wrong)


@pytest.mark.parametrize('mode',['exception','no_response','body_without_status'])
def test_handler_failure_before_response_is_recorded_without_exposing_exception_text(mode):
    captures,sent = [],[]
    async def application(_scope,_receive,_send):
        if mode == 'exception':
            raise RuntimeError('private-exception-value')
        if mode == 'body_without_status':
            await _send({'type':'http.response.body','body':b'private-exception-value'})
    async def receive(): return {'type':'http.request','body':b'body','more_body':False}
    async def send(message): sent.append(message)
    app = RequestCaptureMiddleware(application,captures.append)
    asyncio.run(app({'type':'http','method':'POST','raw_path':b'/a','query_string':b'',
        'client':('127.0.0.1',1),'headers':[]},receive,send))
    assert len(sent) == 2 and sent[0]['status'] == 500
    assert b'private-exception-value' not in sent[-1]['body']
    assert captures[0].body_complete and captures[0].capture_state == 'application_error'



@pytest.mark.parametrize(('status', 'headers', 'state'), [
    (302, [(b'Location', b'/continue?token=private-example')], 'captured'),
    (303, [], 'missing'),
    (307, [(b'location', b'/first'), (b'location', b'/second')], 'ambiguous'),
    (308, [(b'location', b'/invalid\x00target')], 'invalid'),
    (304, [(b'location', b'/unrelated')], None),
])
def test_redirect_receipt_hashes_only_observed_response_location(tmp_path, status, headers, state):
    lab = LocalWebCaptureLab(tmp_path/'lab', baseline())
    captures, sent, _ = asyncio.run(raw_asgi(
        [{'type': 'http.request', 'body': b'', 'more_body': False}],
        response_status=status, response_headers=headers,
    ))
    assert sent[0]['status'] == status
    assert sent[0]['headers'][:-1] == headers
    lab.pipeline(captures[0])
    row = receipts(lab)[0]
    if state is None:
        assert 'redirect' not in row
        return
    expected = hashlib.sha256(headers[0][1]).hexdigest() if state == 'captured' else None
    assert row['redirect'] == {'state': state, 'location_sha256': expected}
    assert 'private-example' not in json.dumps(row)
    assert row['decision'] is None


def test_live_redirect_receipt_binds_real_local_auth_and_resource_policy(tmp_path):
    lab = LocalWebCaptureLab(tmp_path/'lab', baseline())
    response = request(lab, method='GET', url='/continue')
    assert response.status_code == 303 and response.headers['location'] == '/account'
    row = receipts(lab)[0]
    assert row['request_id'] == response.headers['x-capture-id']
    assert row['redirect']['context_state'] == 'review'
    assert len(row['redirect']['evidence_sha256']) == 64
    assert row['redirect']['location_sha256'] == hashlib.sha256(b'/account').hexdigest()
    assert '/account' not in json.dumps(row)
    assert row['decision'] is None and lab.executions == 0

    lab.revoke_session()
    assert request(lab, method='GET', url='/continue').status_code == 401
    assert all('redirect' not in receipt for receipt in receipts(lab) if receipt['status'] == 401)
