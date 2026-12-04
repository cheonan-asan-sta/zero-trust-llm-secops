"""Exercise a local gateway with real WordPress sessions and a fixed read-only resource."""

import argparse
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
import os
from pathlib import Path
from secrets import token_hex
from threading import Thread
from time import time
from uuid import uuid4

import httpx

from scripts.evaluate_local_remote_holdout import fingerprint, read, write

RESOURCE = "wordpress:post-summary"
ACTION = "READ"
TARGET = "/wp-admin/admin-ajax.php?action=zt_fixture_summary"
CONTEXT = "/wp-admin/admin-ajax.php?action=zt_fixture_context"
LOGOUT = "/wp-admin/admin-ajax.php?action=zt_fixture_logout"
PLUGIN = """<?php
add_action('wp_install', function () {
    $id = wp_insert_user(array(
        'user_login' => 'fixture_reader',
        'user_pass' => getenv('WP_ACCESS_FIXTURE_READER'),
        'user_email' => 'reader@example.invalid',
        'role' => 'subscriber'
    ));
    if (is_wp_error($id)) { exit(4); }
});
function zt_fixture_identity() {
    if (!hash_equals(getenv('WP_ACCESS_FIXTURE_BRIDGE'), $_SERVER['HTTP_X_FIXTURE_BRIDGE'] ?? '')) {
        wp_send_json(array(), 403);
    }
    $session = wp_get_session_token();
    if (!is_user_logged_in() || !$session) {
        wp_send_json(array(), 401);
    }
    return array(
        'session_sha256' => hash('sha256', $session),
        'can_read' => current_user_can('manage_options'),
        'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? ''
    );
}
add_action('wp_ajax_zt_fixture_context', function () {
    wp_send_json(zt_fixture_identity());
});
add_action('wp_ajax_zt_fixture_logout', function () {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        wp_send_json(array(), 405);
    }
    zt_fixture_identity();
    wp_destroy_current_session();
    wp_send_json(array('ended' => true));
});
add_action('wp_ajax_zt_fixture_summary', function () {
    $identity = zt_fixture_identity();
    if (!$identity['can_read']) {
        wp_send_json(array(), 403);
    }
    wp_send_json(array_merge($identity, array('published_posts' => (int) wp_count_posts()->publish)));
});
foreach (array('context', 'summary') as $action) {
    add_action('wp_ajax_nopriv_zt_fixture_'.$action, 'zt_fixture_identity');
}
"""

# Freeze evaluation truth independently from incoming HTTP.
CASES = {
    "approved_admin": (200, "approved"),
    "approved_admin_second_session": (200, "approved"),
    "subscriber_with_approval": (403, "wordpress_role_denied"),
    "expired_admin_approval": (403, "approval_expired"),
    "admin_without_approval": (403, "approval_missing"),
    "admin_approval_for_other_resource": (403, "approval_scope_mismatch"),
    "anonymous": (401, "wordpress_session_missing"),
    "authority_exchange_unavailable": (503, "authority_unavailable"),
    "revoked_after_approved_read": (403, "approval_revoked"),
    "replacement_session_after_approved_read": (403, "approval_missing"),
    "wordpress_session_ended_after_approved_read": (401, "wordpress_session_missing"),
}

# Each of these cases follows an earlier successful request in CASES.
FOLLOW_UPS = {
    "revoked_after_approved_read": "approved_admin",
    "replacement_session_after_approved_read": "approved_admin",
    "wordpress_session_ended_after_approved_read": "approved_admin_second_session",
    "authority_exchange_unavailable": "approved_admin",
}


@dataclass(frozen=True)
class Approval:
    resource: str
    action: str
    begins: int
    expires: int
    revoked_at: int | None = None

    def valid_at(self, observed_at):
        return (self.begins <= observed_at < self.expires
                and (self.revoked_at is None or observed_at < self.revoked_at))


def fixture_helper(path):
    spec = importlib.util.spec_from_file_location("wp_disposable_fixture", path)
    if not spec or spec.loader is None:
        raise ValueError("WordPress fixture helper unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def login(base, actor, password):
    with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
        client.get("/wp-login.php")
        response = client.post("/wp-login.php", data={
            "log": actor, "pwd": password, "wp-submit": "Log In", "testcookie": "1",
            "redirect_to": base + "/wp-admin/",
        })
        if response.status_code != 302:
            raise RuntimeError("native WordPress fixture login failed")
        cookies = [f"{item.name}={item.value}" for item in client.cookies.jar
                   if item.name.startswith("wordpress_logged_in_")]
        if len(cookies) != 1:
            raise RuntimeError("WordPress login did not issue a session cookie")
        return cookies[0]


def upstream(base, target, cookie, bridge, request_id, *, method="GET"):
    with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
        return client.request(method, target, headers={"cookie": cookie, "x-fixture-bridge": bridge,
                                           "x-request-id": request_id})


def execute(base, cookie, bridge, request_id, registry, observed_at):
    try:
        context = upstream(base, CONTEXT, cookie, bridge, request_id)
    except httpx.RequestError:
        return 503, "authority_unavailable", None, False, None
    if context.status_code == 401:
        return 401, "wordpress_session_missing", None, False, None
    if context.status_code != 200:
        return 503, "authority_unavailable", None, False, None
    try:
        identity = context.json()
    except ValueError:
        return 503, "authority_unavailable", None, False, None
    session = identity.get("session_sha256") if isinstance(identity, dict) else None
    if (not isinstance(session, str) or len(session) != 64 or any(c not in "0123456789abcdef" for c in session)
            or identity.get("request_id") != request_id or type(identity.get("can_read")) is not bool):
        return 503, "authority_unavailable", None, False, None
    grant = registry.get(session)
    if not identity["can_read"]:
        return 403, "wordpress_role_denied", session, False, grant
    if grant is None:
        return 403, "approval_missing", session, False, None
    if grant.revoked_at is not None and observed_at >= grant.revoked_at:
        return 403, "approval_revoked", session, False, grant
    if not grant.valid_at(observed_at):
        return 403, "approval_expired", session, False, grant
    if (grant.resource, grant.action) != (RESOURCE, ACTION):
        return 403, "approval_scope_mismatch", session, False, grant
    try:
        response = upstream(base, TARGET, cookie, bridge, request_id)
        document = response.json() if response.status_code == 200 else {}
    except (httpx.RequestError, ValueError):
        return 503, "resource_confirmation_unavailable", session, False, grant
    valid = (isinstance(document, dict) and document.get("session_sha256") == session and document.get("request_id") == request_id
             and document.get("can_read") is True and type(document.get("published_posts")) is int
             and document["published_posts"] > 0)
    if not valid:
        return 503, "resource_confirmation_unavailable", session, False, grant
    return 200, "approved", session, True, grant


def exercise(web_port, admin_password, reader_password, bridge):
    base = f"http://127.0.0.1:{web_port}"
    cookies, registry, receipts = {}, {}, {}
    for name in CASES:
        if name in FOLLOW_UPS:
            continue
        if name == "anonymous":
            cookies[name] = ""
            continue
        reader = name == "subscriber_with_approval"
        cookie = login(base, "fixture_reader" if reader else "fixture_admin",
                       reader_password if reader else admin_password)
        response = upstream(base, CONTEXT, cookie, bridge, uuid4().hex)
        response.raise_for_status()
        session = response.json()["session_sha256"]
        cookies[name] = cookie
        now = int(time())
        if name != "admin_without_approval":
            registry[session] = Approval(
                "wordpress:other-summary" if name == "admin_approval_for_other_resource" else RESOURCE,
                ACTION, now - 60, now - 1 if name == "expired_admin_approval" else now + 3600,
            )

    active_bridge = bridge

    class Gateway(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != TARGET:
                self.send_error(404)
                return
            request_id = uuid4().hex
            observed_at = int(time())
            status, reason, session, forwarded, grant = execute(
                base, self.headers.get("cookie", ""), active_bridge, request_id, registry, observed_at,
            )
            receipts[request_id] = {
                "request_id": request_id, "resource": RESOURCE, "action": ACTION,
                "session_verified": session is not None,
                "session_sha256": session, "approval_present": grant is not None,
                "approval_scoped": grant is not None and (grant.resource, grant.action) == (RESOURCE, ACTION),
                "approval_valid_now": grant is not None and grant.valid_at(observed_at),
                "approval_revoked": grant is not None and grant.revoked_at is not None and grant.revoked_at <= observed_at,
                "target_sha256": sha256(self.path.encode()).hexdigest(),
                "status": status, "reason": reason, "protected_read_confirmed": forwarded,
                "review_without_evidence": True, "review_with_evidence": not forwarded,
            }
            self.send_response(status)
            self.send_header("X-Request-ID", request_id)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    results = {}
    with HTTPServer(("127.0.0.1", 0), Gateway) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}",
                              timeout=10, trust_env=False) as client:
                for name, (status, reason) in CASES.items():
                    if name in FOLLOW_UPS:
                        original = FOLLOW_UPS[name]
                        previous = results[original]
                        cookie = cookies[original]
                        if name == "revoked_after_approved_read":
                            session = previous["session_sha256"]
                            registry[session] = replace(registry[session], revoked_at=int(time()))
                        elif name == "replacement_session_after_approved_read":
                            cookie = login(base, "fixture_admin", admin_password)
                        elif name == "wordpress_session_ended_after_approved_read":
                            ended = upstream(base, LOGOUT, cookie, bridge, uuid4().hex, method="POST")
                            assert ended.status_code == 200 and ended.json() == {"ended": True}
                        else:
                            active_bridge = token_hex(32)
                    else:
                        cookie = cookies[name]
                    response = client.get(TARGET, headers={"Cookie": cookie})
                    active_bridge = bridge
                    receipt = receipts[response.headers["x-request-id"]]
                    assert response.status_code == receipt["status"] == status
                    assert receipt["reason"] == reason
                    assert receipt["protected_read_confirmed"] is (status == 200)
                    assert receipt["session_verified"] is (name not in {
                        "anonymous", "wordpress_session_ended_after_approved_read", "authority_exchange_unavailable",
                    })
                    if name in FOLLOW_UPS:
                        assert receipt["request_id"] != previous["request_id"]
                        if name == "revoked_after_approved_read":
                            assert receipt["session_sha256"] == previous["session_sha256"]
                            assert receipt["approval_present"] and receipt["approval_revoked"]
                        if name == "replacement_session_after_approved_read":
                            assert receipt["session_sha256"] != previous["session_sha256"]
                            assert not receipt["approval_present"]
                    results[name] = receipt
        finally:
            server.shutdown()
            thread.join(10)
    assert len({r["target_sha256"] for r in results.values()}) == 1
    assert len({r["session_sha256"] for r in results.values() if r["session_verified"]}) == 7
    metrics = {}
    for state in ("review_without_evidence", "review_with_evidence"):
        counts = Counter()
        for case, receipt in results.items():
            must_review = CASES[case][0] != 200
            counts["tp" if receipt[state] and must_review else "fp" if receipt[state]
                   else "fn" if must_review else "tn"] += 1
        metrics[state] = {k: counts[k] for k in ("tp", "fp", "fn", "tn")}
    return {"cases": results, "review_counts": metrics}


def run(package, helper, output, xampp):
    runner = fixture_helper(helper)
    reader, bridge = token_hex(24), token_hex(32)
    os.environ.update(WP_ACCESS_FIXTURE_READER=reader, WP_ACCESS_FIXTURE_BRIDGE=bridge)
    baseline = Path("docs/infrastructure-results/fixed-web-targets-20261203.json")
    gate_sha = fingerprint(baseline)

    def install(site):
        # The inherited fixture creates this directory after setup_site.
        (site / "zt-fixture-bootstrap.php").write_text(PLUGIN, encoding="utf-8")
        runner.PLUGIN += "\nrequire dirname(__DIR__, 2).'/zt-fixture-bootstrap.php';\n"

    result = runner.collect(package, xampp, "twentytwentythree", setup_site=install,
                            admin_visit=lambda port, secret: exercise(port, secret, reader, bridge))
    if fingerprint(baseline) != gate_sha:
        raise RuntimeError("fixed benchmark gate changed during the fixture")
    write(output, {
        **result, "wordpress": "6.6.1", "package_sha256": fingerprint(package),
        "fixture_helper_sha256": fingerprint(helper), "runner_sha256": fingerprint(Path(__file__)),
        "provider_calls": 0, "historical_requests_replayed": 0,
        "fixed_gate_sha256": gate_sha, "fixed_gate_both_pass": read(baseline)["both_pass"],
        "scope": "Local WordPress access confirmation and fixture gateway; public benchmark is unchanged.",
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "helper", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--xampp", type=Path, default=Path("C:/xampp"))
    run(**vars(parser.parse_args()))
