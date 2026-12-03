"""Local ASGI request capture into signed web facts and the durable ledger."""

import asyncio
import base64
import hashlib
import ipaddress
import logging
import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import RLock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.responses import JSONResponse

from app.config import get_settings
from app.security import Principal
from app.services.web_access_evidence import (
    ACCESS_PATH,
    CAPTURE_STATE,
    EVIDENCE_STATE,
    WebAccessCapture,
    WebAccessEvidence,
    provider_identity,
)
from scripts.ca_recovery_state import atomic
from scripts.f1_lab.operation_context import canonical, core_features
from scripts.f1_lab.raw_semantics import semantic_observations
from scripts.f1_lab.web_durable_risk import DurableWebRisk
from scripts.f1_lab.web_evidence_ledger import require
from scripts.f1_lab.web_parameter_reference import (
    observes_encoded_target,
    observes_parameter_reference,
)
from scripts.f1_lab.web_residual import build_evidence, encoded_argv_request
from scripts.f1_lab.web_response_completion import CompletionSpool, TransportObservation
from scripts.f1_lab.web_verified_context import (
    REDIRECT_STATUSES,
    Authentication,
    Authorization,
    RedirectBundle,
    RedirectRequest,
    Runtime,
    ServerProof,
    WebBundle,
    WebFacts,
    WebRequest,
    digest,
    digest_raw,
    proof_bytes,
)

STATE_KEY = 'secops_server_observation'


@dataclass(frozen=True)
class ServerObservation:
    principal: Principal | None
    session_id: str | None
    session_version: int | None
    resource_id: str | None
    authentication: Authentication
    authorization: Authorization | None
    runtime: Runtime | None
    execution_scope: str = 'local_fixed_fixture_only'


@dataclass(frozen=True)
class RedirectObservation:
    state: str
    location_sha256: str | None = None


def observe_redirect(status, headers):
    if status not in REDIRECT_STATUSES:
        return None
    locations = [value for name, value in headers if name.lower() == b'location']
    if not locations:
        return RedirectObservation('missing')
    if len(locations) != 1:
        return RedirectObservation('ambiguous')
    value = locations[0]
    if not isinstance(value, bytes) or not 0 < len(value) <= 4096 or any(
        byte <= 32 or byte >= 127 for byte in value
    ):
        return RedirectObservation('invalid')
    return RedirectObservation('captured', hashlib.sha256(value).hexdigest())


@dataclass(frozen=True)
class Capture:
    request_id: str
    method: str
    target_sha256: str
    raw_target: str | None = field(repr=False)
    body_sha256: str | None
    body_bytes: int
    body_complete: bool
    peer_ip: str | None
    status: int
    observed_at: datetime
    observation: ServerObservation | None
    capture_state: str
    redirect: RedirectObservation | None = None
    access_evidence: WebAccessEvidence | None = None
    provider_identity_sha256: str | None = None

    def request_record(self):
        return {'schema':'zt-web-request-capture-1','request_id':self.request_id,'method':self.method,
            'target_sha256':self.target_sha256,'body_sha256':self.body_sha256,'body_bytes':self.body_bytes,
            'body_complete':self.body_complete,'status':self.status,'observed_at':self.observed_at.isoformat(),
            'capture_state':self.capture_state}


class RequestCaptureMiddleware:
    def __init__(self, app, sink, *, max_body_bytes=1048576, max_chunks=1024, receive_seconds=5.,
                 protected_access_only=False, completion_spool=None):
        require(get_settings().app_environment in {'local','test'},'web_capture_local_test_only')
        require(type(max_body_bytes) is int and 1 <= max_body_bytes <= 1048576
                and type(max_chunks) is int and 1 <= max_chunks <= 4096
                and type(receive_seconds) in {int,float} and .01 <= receive_seconds <= 30,
                'web_capture_limits')
        self.app,self.sink = app,sink
        self.max_body,self.max_chunks,self.seconds = max_body_bytes,max_chunks,receive_seconds
        self.protected_access_only = protected_access_only
        require(completion_spool is None or isinstance(completion_spool, CompletionSpool), 'web_completion_config')
        if completion_spool is not None and isinstance(sink, WebCapturePipeline):
            require(all((s.tenant_id, s.server_id) == (sink.operator.tenant_id, sink.server_id)
                        for s in completion_spool.scopes.values()), 'web_completion_pipeline_scope')
        self.completion_spool = completion_spool

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or (
            self.protected_access_only and (scope.get('path'), scope.get('method')) != (ACCESS_PATH, 'POST')
        ):
            await self.app(scope,receive,send)
            return
        require(get_settings().app_environment in {'local','test'},'web_capture_local_test_only')
        request_id = secrets.token_hex(16)
        scope.setdefault('state',{})['secops_capture_id'] = request_id
        raw_path,query = scope.get('raw_path'),scope.get('query_string',b'')
        valid_target = isinstance(raw_path,bytes) and isinstance(query,bytes)
        raw = raw_path+(b'?'+query if query else b'') if valid_target else b''
        target = None
        try:
            if valid_target and 0 < len(raw) <= 16384:
                value = raw.decode('ascii')
                if value.startswith('/') and all(32 < ord(c) < 127 and c != '"' for c in value):
                    target = value
        except UnicodeError:
            pass
        peer = None
        try:
            peer = str(ipaddress.ip_address(scope['client'][0]))
        except (ValueError,TypeError,KeyError,IndexError):
            pass
        chunks,hashed,size,complete = [],hashlib.sha256(),0,False
        failure,status = 'complete',200
        try:
            async with asyncio.timeout(self.seconds):
                for _ in range(self.max_chunks):
                    message = await receive()
                    kind = message.get('type') if isinstance(message,dict) else None
                    if kind == 'http.disconnect':
                        failure,status = 'disconnected',400
                        break
                    if (kind != 'http.request' or not isinstance(message.get('body',b''),bytes)
                            or type(message.get('more_body',False)) is not bool):
                        failure,status = 'invalid_body_stream',400
                        break
                    body = message.get('body',b'')
                    size += len(body)
                    if size > self.max_body:
                        failure,status = 'body_limit',413
                        break
                    chunks.append({'type':'http.request','body':body,'more_body':bool(message.get('more_body',False))})
                    hashed.update(body)
                    if not message.get('more_body',False):
                        complete = True
                        break
                else:
                    failure,status = 'chunk_limit',413
        except TimeoutError:
            failure,status = 'body_timeout',408
        except ConnectionError:
            failure,status = 'disconnected',400
        if target is None and complete:
            failure,status = 'invalid_raw_target',400
        delivered = False
        aborted = False
        recorded = observation = None
        observing = invalidated = False
        def capture(code, headers=()):
            context = scope['state'].get(STATE_KEY)
            access = scope['state'].get(EVIDENCE_STATE) if self.protected_access_only else None
            identity = None
            if self.protected_access_only:
                app_state = getattr(scope.get('app'), 'state', None)
                authority = getattr(app_state, 'oidc_live_authority', None)
                if callable(authority):
                    identity = provider_identity(
                        scope['state'].get('principal'), getattr(authority, 'issuer', None),
                    )
            return Capture(request_id,scope['method'],hashlib.sha256(raw).hexdigest(),target,
                hashed.hexdigest() if complete else None,size,complete,peer,code,datetime.now(UTC),
                context if isinstance(context,ServerObservation) else None,failure,observe_redirect(code, headers),
                access if isinstance(access,WebAccessEvidence) else None, identity)
        async def unavailable():
            await JSONResponse({'detail':'Capture unavailable'},status_code=503)(scope,receive,send)

        def persist(code, headers=()):
            nonlocal recorded
            try:
                value = capture(code, headers)
                self.sink(value)
            except (ValueError,OSError):
                return False
            if self.completion_spool is not None:
                recorded = value.request_record()
            return True

        if not complete or target is None:
            saved = persist(status)
            if not saved and not self.protected_access_only:
                await unavailable()
                return
            await JSONResponse({'detail':failure},status_code=status,
                headers={'X-Capture-Id':request_id} if saved else None)(scope,receive,send)
            return
        if self.protected_access_only:
            scope['state'][CAPTURE_STATE] = WebAccessCapture(
                request_id, scope['method'], hashlib.sha256(raw).hexdigest(), hashed.hexdigest(),
            )
        cursor = 0
        async def replay():
            nonlocal cursor
            if cursor < len(chunks):
                message = chunks[cursor]
                cursor += 1
                return message
            return await receive()
        async def forward(message):
            nonlocal delivered,aborted,observation
            if aborted:
                return
            if message['type'] == 'http.response.start':
                require(not delivered,'web_capture_response_started_twice')
                response_headers = list(message.get('headers', []))
                saved = persist(message['status'], response_headers)
                if not saved and not self.protected_access_only:
                    aborted = True
                    await unavailable()
                    return
                delivered = True
                response_headers = [(k,v) for k,v in response_headers if k.lower() != b'x-capture-id']
                if saved:
                    response_headers.append((b'x-capture-id',request_id.encode()))
                    if self.completion_spool is not None and recorded['body_bytes'] == 0:
                        file = self.completion_spool.scopes.get(recorded['target_sha256'])
                        if file is not None:
                            observation = TransportObservation(scope, send, file, message['status'],
                                response_headers, message.get('trailers', False))
                message = {**message,'headers':response_headers}
            elif message['type'] == 'http.response.body':
                require(delivered,'web_capture_response_not_started')
            if observation is not None:
                observation.before()
            await send(message)
            if observation is not None:
                observation.after(message)

        async def observed_send(message):
            nonlocal observing,invalidated
            # An application can catch a send error. The evidence remains unusable.
            if observing:
                invalidated = True
            observing = True
            try:
                await forward(dict(message))
            except BaseException:
                invalidated = True
                raise
            finally:
                observing = False

        try:
            await self.app(scope,replay,forward if self.completion_spool is None else observed_send)
            require(delivered or aborted,'web_capture_application_no_response')
            if not invalidated and not observing and observation is not None and observation.completed():
                try:
                    await asyncio.to_thread(self.completion_spool._save, recorded, observation.count,
                                            observation.hash.hexdigest())
                except (OSError, ValueError, sqlite3.Error):
                    logging.getLogger(__name__).warning('Local response completion receipt was not saved')
        except Exception:
            if delivered or aborted:
                raise
            failure = 'application_error'
            saved = persist(500)
            if not saved and not self.protected_access_only:
                await unavailable()
                return
            await JSONResponse({'detail':'Application failed'},status_code=500,
                headers={'X-Capture-Id':request_id} if saved else None)(scope,receive,send)


class WebCapturePipeline:
    """Single-process receipt spool. Authoritative risk remains in the ledger."""

    def __init__(self, model, operator, directory, *, server_id, keys, source_ids, max_records=1000,
                 observe_parameter_references=False, observe_encoded_targets=False):
        require(isinstance(model,DurableWebRisk) and type(max_records) is int and 1 <= max_records <= 1000
                and type(observe_parameter_references) is bool and type(observe_encoded_targets) is bool
                and set(keys) == set(source_ids) == {'authentication','authorization','runtime'}
                and all(isinstance(k,Ed25519PrivateKey) for k in keys.values()),'web_capture_pipeline_config')
        directory = Path(directory)
        require(not directory.exists() and not directory.is_symlink(),'web_capture_fresh_spool')
        directory.mkdir(parents=True,mode=0o700)
        self.model,self.operator,self.directory,self.server_id = model,operator,directory,server_id
        self.keys,self.sources,self.maximum = dict(keys),dict(source_ids),max_records
        self.observe_parameter_references = observe_parameter_references
        self.observe_encoded_targets = observe_encoded_targets
        self.lock = RLock()
        self._requests = {}

    def request_for(self, request_id, principal):
        with self.lock:
            request = self._requests.get(request_id)
            require(request is not None,'web_capture_request_unavailable')
            self.model.verified.bridge._authorize(principal,request.tenant_id,self.operator.subject)
            return request.model_copy(deep=True)

    def _sign(self, challenge, observations, moment):
        proofs = []
        for observed in observations:
            source, key_id = self.sources[observed.kind]
            proof = ServerProof(schema_version='zt-web-server-proof-1', tenant_id=challenge.request.tenant_id,
                source_id=source, key_id=key_id, request_sha256=challenge.sha256, observed_at=moment,
                issued_at=moment, expires_at=moment+timedelta(seconds=30), observation=observed, signature='A'*86)
            signature = base64.urlsafe_b64encode(self.keys[observed.kind].sign(proof_bytes(proof))).decode().rstrip('=')
            proofs.append(proof.model_copy(update={'signature': signature}))
        return proofs

    def _redirect_context(self, value, observation, raw_line):
        redirect = value.redirect
        if (value.capture_state != 'complete' or redirect.state != 'captured'
                or value.status not in REDIRECT_STATUSES or value.method not in {'GET', 'POST', 'HEAD'}):
            return None
        moment = value.observed_at
        raw_sha = digest_raw(raw_line)
        request = RedirectRequest(tenant_id=observation.principal.tenant_id, server_id=self.server_id,
            request_id=value.request_id, case_id=digest(['redirect', value.request_id, raw_sha]),
            subject_id=observation.principal.subject, session_id=observation.session_id,
            session_version=observation.session_version, resource_id=observation.resource_id, method=value.method,
            target_sha256=value.target_sha256, body_sha256=value.body_sha256, raw_line_sha256=raw_sha,
            observed_at=moment, status=value.status, location_sha256=redirect.location_sha256)
        bridge = self.model.verified.bridge
        try:
            challenge = bridge.issue(request, self.operator, now=moment)
        except ValueError:
            return WebFacts('unavailable', 'web_redirect_challenge_unavailable')
        bundle = RedirectBundle(proofs=self._sign(challenge, (observation.authentication, observation.authorization), moment))
        return bridge.check_redirect(challenge.nonce, bundle, request, self.operator, now=moment)

    def __call__(self, value):
        require(get_settings().app_environment in {'local','test'} and isinstance(value,Capture),'web_capture_local_only')
        with self.lock:
            require(len(list(self.directory.iterdir())) < self.maximum,'web_capture_spool_capacity')
            require(len(value.request_id) == 32 and set(value.request_id) <= set('0123456789abcdef'), 'web_capture_id')
            record = {**value.request_record(),'context_state':'unavailable','decision':None,
                'source_kind':'local_asgi_projection','independent_malicious_label':None}
            if (self.observe_parameter_references and value.capture_state == 'complete' and value.body_complete
                    and observes_parameter_reference(value.method, value.raw_target)):
                record['parameter_reference_review'] = 'relative_parent_v1'
            if (self.observe_encoded_targets and value.capture_state == 'complete' and value.body_complete
                    and value.body_bytes == 0 and observes_encoded_target(value.method, value.raw_target)):
                record['target_encoding_review'] = 'encoded_target_v1'
            if value.redirect is not None:
                record['redirect'] = {
                    'state': value.redirect.state, 'location_sha256': value.redirect.location_sha256,
                }
            observation = value.observation
            request = None
            usable = (value.body_complete and value.raw_target is not None and value.peer_ip is not None
                and isinstance(observation,ServerObservation) and isinstance(observation.principal,Principal)
                and observation.session_id is not None and observation.session_version is not None
                and observation.resource_id is not None and observation.authorization is not None
                and (observation.runtime is not None or observation.authorization.action == 'redirect'))
            if usable:
                # This is an explicit server projection, not a publisher's raw
                # log. '-' marks unavailable response bytes/referer/agent.
                moment = value.observed_at
                months = ('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
                stamp = f'{moment.day:02}/{months[moment.month-1]}/{moment.year}:{moment:%H:%M:%S} +0000'
                raw_line = f'{value.peer_ip} - - [{stamp}] "{value.method} {value.raw_target} HTTP/1.1" {value.status} - "-" "-"\n'
                record['identity_sha256'] = digest([observation.principal.tenant_id,observation.principal.subject,
                    observation.session_id,observation.session_version])
                record['execution_scope'] = observation.execution_scope
                if value.redirect is not None and observation.authorization.action == 'redirect':
                    facts = self._redirect_context(value, observation, raw_line)
                    if facts is not None:
                        record['redirect'].update(context_state=facts.state, evidence_sha256=facts.evidence_sha256)
                if (observation.runtime is not None and observation.authorization.action == 'execute_uploaded_script'
                        and encoded_argv_request(raw_line)):
                    evidence = next(iter(build_evidence([(1,None,raw_line)],'access',digest_raw(raw_line)).values()))
                    request = WebRequest(tenant_id=observation.principal.tenant_id,server_id=self.server_id,
                        request_id=value.request_id,case_id=evidence.case_id,subject_id=observation.principal.subject,
                        session_id=observation.session_id,session_version=observation.session_version,
                        resource_id=observation.resource_id,method=value.method,target_sha256=value.target_sha256,
                        body_sha256=value.body_sha256,raw_line_sha256=digest_raw(raw_line),observed_at=moment)
                    challenge = self.model.verified.bridge.issue(request,self.operator,now=moment)
                    proofs = self._sign(challenge,
                        (observation.authentication, observation.authorization, observation.runtime), moment)
                    result = self.model.decide(request,{**core_features(raw_line),**semantic_observations(raw_line)},
                        request.case_id,evidence=evidence,nonce=challenge.nonce,bundle=WebBundle(proofs=proofs),
                        raw_line=raw_line,principal=self.operator,now=moment)
                    record['context_state'] = result.evidence_state
                    record['case_id'] = request.case_id
                    record['decision'] = {'score':result.score,'alert':result.alert,'review':result.review,
                        'verified_adverse':result.verified_adverse,'journal_head_sha256':result.journal_head_sha256}
                else:
                    record['context_state'] = 'outside_encoded_command_scope'
            path = self.directory/(value.request_id+'.json')
            require(not path.exists(),'web_capture_duplicate_server_id')
            atomic(path,canonical(record)+b'\n')
            path.chmod(0o600)
            if request is not None:
                self._requests[value.request_id] = request.model_copy(deep=True)
