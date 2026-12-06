"""Transport and durable retry shared by authenticated login collectors."""

import logging
from contextlib import contextmanager
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from threading import Event, Thread
from time import monotonic
from typing import Literal

import httpx
from pydantic import ValidationError

from app.services.audit_transfer import AuditTransferError
from app.services.login_delivery import (
    LoginDeliveryBusy,
    LoginDeliveryIdentity,
    lock_login_delivery,
)
from app.zero_trust_models import LoginDeliveryReceipt

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class LoginAnalysisDelivery:
    response: httpx.Response
    evidence_state: Literal["verified", "missing", "expired", "queued"]
    committed: LoginDeliveryReceipt | None = None

    @property
    def result(self):
        if self.committed is not None:
            return self.committed.result.model_dump(mode="json")
        return None if self.evidence_state == "queued" else self.response.json()


def _retry_after(response, now):
    if response.status_code not in {429, 503}:
        return 0
    value = response.headers.get("Retry-After", "").strip()
    if not value or len(value) > 80:
        return 0
    try:
        if value.isascii() and value.isdigit():
            seconds = int(value)
        else:
            deadline = parsedate_to_datetime(value)
            if deadline.utcoffset() is None:
                return 0
            seconds = deadline.timestamp() - now
        return max(0, min(3600, seconds))
    except (ValueError, OverflowError, OSError):
        return 0


class LoginQueueDelivery:
    def _send_pending(self, body):
        queued = LoginAnalysisDelivery(httpx.Response(202), "queued")
        try:
            response = self.analysis_client.post(
                "/analysis/login-delivery",
                json=body.model_dump(mode="json"),
                follow_redirects=False,
            )
        except httpx.TransportError as error:
            if isinstance(error, httpx.TimeoutException):
                code = "transport_timeout"
            elif isinstance(error, httpx.ConnectError):
                code = "transport_connect"
            else:
                code = "transport_interrupted"
            self.spool.fail(
                body, now=self.clock(), policy=self.retry_policy, code=code, outage=True
            )
            return queued
        status = response.status_code
        if status in {408, 429} or status >= 500:
            now = self.clock()
            self.spool.fail(
                body,
                now=now,
                policy=self.retry_policy,
                code=f"http_{status}",
                status=status,
                delay_hint=_retry_after(response, now),
                outage=True,
            )
            return queued
        if not response.is_success:
            self.spool.fail(
                body,
                now=self.clock(),
                policy=self.retry_policy,
                code=f"http_{status}",
                status=status,
                permanent=True,
            )
            response.raise_for_status()
        try:
            receipt = LoginDeliveryReceipt.model_validate_json(response.content)
        except ValidationError:
            self.spool.fail(
                body,
                now=self.clock(),
                policy=self.retry_policy,
                code="receipt_invalid",
                status=status,
            )
            return queued
        identity = LoginDeliveryIdentity.from_request(body)
        if (
            status != 200
            or receipt.result.analysis_id != identity.analysis_id
            or receipt.result.login_delivery_sha256 != identity.payload_sha256
            or receipt.result.event_id != body.event.event_id
            or receipt.result.actor_id != body.collector_subject
            or receipt.result.tenant_id != body.tenant_id
        ):
            self.spool.fail(
                body,
                now=self.clock(),
                policy=self.retry_policy,
                code="receipt_mismatch",
                status=status,
            )
            return queued
        self.spool.acknowledge(body, now=self.clock(), policy=self.retry_policy, receipt=receipt)
        return LoginAnalysisDelivery(response, receipt.evidence_state, receipt)

    def _dispatch(self, *, event_id=None):
        try:
            with lock_login_delivery(self.spool.path, "00"):
                body = self.spool.peek(now=self.clock())
                if body is None or (event_id is not None and body.event.event_id != event_id):
                    return None
                return self._send_pending(body)
        except LoginDeliveryBusy:
            return None

    def flush_pending(self, *, limit=50):
        if self.spool is None:
            raise ValueError("configure a persistent login queue before replay")
        sent = 0
        for _ in range(limit):
            try:
                outcome = self._dispatch()
            except httpx.HTTPStatusError:
                continue  # Rejected rows are retained separately from retryable work.
            if outcome is None:
                break
            if outcome.evidence_state != "queued":
                sent += 1
        return sent

    def replay_until_stopped(self, stop, *, interval=1, status_path=None, batch_size=50):
        """Drain in the current thread so a service supervisor sees failures."""
        if self.spool is None or interval <= 0:
            raise ValueError(
                "durable replay requires a persistent login queue and positive interval"
            )
        if status_path is not None:
            from scripts.f1_lab.login_queue_status import publish_queue_status

        next_status = 0
        while not stop.is_set():
            if status_path is not None and monotonic() >= next_status:
                try:
                    publish_queue_status(self.spool, status_path)
                except (AuditTransferError, OSError):
                    LOGGER.warning("Login queue status publication failed")
                next_status = monotonic() + 5
            self.flush_pending(limit=batch_size)
            due = self.spool.next_attempt()
            wait = interval if due is None else min(interval, max(0.01, due - self.clock()))
            if status_path is not None:
                wait = min(wait, max(0, next_status - monotonic()))
            stop.wait(wait)

    @contextmanager
    def replaying(self, *, interval=1, status_path=None):
        """Start with the existing queue and drain it again after short outages."""
        if self.spool is None or interval <= 0:
            raise ValueError(
                "durable replay requires a persistent login queue and positive interval"
            )
        stop = Event()
        worker = Thread(
            target=self.replay_until_stopped,
            args=(stop,),
            kwargs={"interval": interval, "status_path": status_path},
            name="login-delivery-replay",
            daemon=True,
        )
        worker.start()
        try:
            yield self
        finally:
            stop.set()
            worker.join()
