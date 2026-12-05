"""Owned case metadata for the optional offline NGINX integration; no identity inferred from HTTP."""

import hashlib
import json
import os
import secrets
import tempfile
from datetime import datetime
from pathlib import Path

import httpx

from app.config import get_settings
from app.models import SecurityEvent
from scripts.f1_lab.web_capture_lab import LocalWebCaptureLab
from scripts.f1_lab.web_capture_transport import loopback_http
from scripts.f1_lab.web_gateway_case_review import CaseGatewayReview, source_event_id

RESOURCE = "owned-static-stylesheet"


def owned_read(event_id, time, resource=RESOURCE):
    # Predeclared BYOD onboarding metadata creates a benign policy review case. It is not a gateway fact.
    return SecurityEvent(
        event_id=event_id,
        timestamp=time,
        user={"user_id": "owned-reader", "role": "reader"},
        device={"device_id": "owned-new-device", "managed": False, "security_posture": "unknown"},
        network={"ip": "127.0.0.1", "location": "owned-lab", "access_method": "office"},
        resource={"resource_id": resource, "resource_type": "public-file", "sensitivity": "public"},
        action="READ",
        auth_context={},
        behavior={"new_device": True},
    )


class CaseDemo:
    def __init__(self, scope):
        # Executed in the disposable offline backend container before requests/receipts are created.
        self.directory = Path(tempfile.mkdtemp(prefix="owned-case-demo-"))
        self.api_key = secrets.token_urlsafe(32)
        os.chdir(self.directory)
        os.environ.update(
            AUTH_MODE="api_key",
            API_KEY_SHA256=hashlib.sha256(self.api_key.encode()).hexdigest(),
            API_KEY_TENANT_ID=scope.tenant_id,
            API_KEY_SUBJECT="local-reviewer",
            API_KEY_ROLES="analyst",
        )
        get_settings.cache_clear()
        from app import main

        self.main = main
        self.lab = LocalWebCaptureLab(
            self.directory / "capture", baseline=None, tenant_id=scope.tenant_id
        )
        self.events = {}

    def observe_before_body(self, gateway, scope, capture_id):
        # Independent source payload exists before the first response-body write, edge log or signed receipt.
        record = json.loads((self.lab.pipeline.directory / (capture_id + ".json")).read_bytes())
        assert record["request_id"] == capture_id and capture_id not in self.events
        self.events[capture_id] = owned_read(
            source_event_id(gateway, scope, RESOURCE, record),
            datetime.fromisoformat(record["observed_at"]),
        )

    def check(self, scope, key, spool, gateway, anchor, raw, rows, captures):
        path = self.directory / "sealed"
        path.mkdir()
        (path / (anchor + ".jsonl")).write_bytes(raw)
        review = CaseGatewayReview(
            cases=self.main.case_store,
            pipeline=self.lab.pipeline,
            gateway=gateway,
            scope=scope,
            resource=RESOURCE,
            key=key.public_key(),
            receipt_db=spool.database,
            sealed_logs=path,
            claims_db=self.directory / "claims.db",
        )
        review.initialize()
        assert set(self.events) == {c["request_id"] for c in captures}
        originals = [self.events[row["capture"]] for row in rows[:2]]
        companion = owned_read(
            "owned-independent-review-event", originals[0].timestamp, "owned-other-public-resource"
        )
        body = {
            "events": [e.model_dump(mode="json") for e in [*self.events.values(), companion]],
            "policy": {"minimum_repeated_events": 2},
            "note": "Owned device onboarding review.",
        }
        with (
            loopback_http(self.main.app, http="h11") as base,
            httpx.Client(
                trust_env=False, timeout=10, base_url=base, headers={"X-API-Key": self.api_key}
            ) as client,
        ):
            made = client.post("/cases/from-events", json=body)
            assert made.status_code == 200, ("case_create", made.status_code)
            cases = made.json()["cases"]
            assert len(cases) == 1
            case_url = "/cases/" + cases[0]["case_id"]
            url = case_url + "/web-gateway-observation"
            before = client.get(case_url)
            assert before.status_code == 200 and client.get(url).status_code == 404
            # The real startup hook, exercised only on this dedicated test app before serving the new path.
        self.main.install_local_gateway_case_review(review)
        with (
            loopback_http(self.main.app, http="h11") as base,
            httpx.Client(
                trust_env=False, timeout=10, base_url=base, headers={"X-API-Key": self.api_key}
            ) as client,
        ):
            assert client.get(url).json()["observation"]["state"] == "unverified"
            for original, row in zip(originals, rows[:2], strict=True):
                assert review.register(
                    cases[0]["case_id"],
                    original,
                    edge_id=row["edge"],
                    capture_id=row["capture"],
                    log_sha256=anchor,
                )
                assert review.register(
                    cases[0]["case_id"],
                    original,
                    edge_id=row["edge"],
                    capture_id=row["capture"],
                    log_sha256=anchor,
                )
            try:
                review.register(
                    cases[0]["case_id"],
                    originals[0],
                    edge_id=rows[1]["edge"],
                    capture_id=rows[1]["capture"],
                    log_sha256=anchor,
                )
            except ValueError:
                pass
            else:
                raise AssertionError("previous request cannot bind the later event")
            partial = rows[-1]
            try:
                review.register(
                    cases[0]["case_id"],
                    self.events[partial["capture"]],
                    edge_id=partial["edge"],
                    capture_id=partial["capture"],
                    log_sha256=anchor,
                )
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "unfinished response cannot become a verified case observation"
                )
            result = client.get(url)
            assert (
                result.status_code == 200
                and result.json()["observation"]["state"] == "verified_server_static_response"
            )
            assert {v.strip() for v in result.headers["cache-control"].split(",")} == {"no-store"}
            observed = result.json()["observation"]
            assert observed["verified_request_count"] == 2 and {
                r["source_event_id"] for r in observed["requests"]
            } == {e.event_id for e in originals}
            assert client.get(url, params={"edge_id": rows[1]["edge"]}).status_code == 422
            assert httpx.get(base + url, trust_env=False).status_code == 401
            assert client.get(case_url).content == before.content
            assert all(
                set(r) == {"source_event_id", "server_bytes", "observation_sha256"}
                for r in observed["requests"]
            )
        return {
            "case_created_by_existing_api": True,
            "default_route_status": 404,
            "unregistered_state": "unverified",
            "pre_body_source_events": len(self.events),
            "verified_case_observations": 2,
            "unrelated_companion_annotated": False,
            "interrupted_case_event_annotated": False,
            "wrong_prior_request_unverified": True,
            "existing_case_response_unchanged": True,
            "duplicate_exact_registration_counted_once": True,
            "unauthenticated_status": 401,
            "client_join_override_status": 422,
        }
