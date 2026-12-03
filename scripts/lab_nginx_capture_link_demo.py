"""Exercise normal localhost requests against cached NGINX and the actual signed completion writer."""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.f1_lab.nginx_capture_link import KEYS, render, verify_link
from scripts.f1_lab.web_capture_transport import loopback_http
from scripts.f1_lab.web_request_capture import RequestCaptureMiddleware
from scripts.f1_lab.web_response_completion import CompletionSpool, StaticFileScope

ASSET = "/base.css"
ROOT = Path(__file__).resolve().parents[1]
NGINX = "sha256:1390db6b01a8b0c865b157c7f036b0772534418b1701f598737de546d208b6e4"
BACKEND = "sha256:5b5c0140758c4c1b90222f1f4e89d27af8d4160f90aca5f947d5f1f7bd5506b9"
GATEWAY = "owned-loopback"
FRONT = 18180
START = """set -eu
while [ ! -f /lab/ready ]; do sleep .1; done
nginx -e /dev/null -p /lab/ -c /lab/nginx.conf -g 'daemon off;' &
p=$!
while [ ! -f /lab/finish ]; do kill -0 "$p"; sleep .1; done
kill -QUIT "$p"
wait "$p"
touch /lab/closed
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inside(*, case_review=False):
    base = Path("/lab")
    file = base / "fixture.css"
    file.write_bytes(b"body { color: green }\n")
    content = file.read_bytes()
    scope = StaticFileScope(tenant_id="local", server_id="local-http" if case_review else "fixture", target_sha256=sha(ASSET.encode()),
                            file_sha256=sha(content), file_bytes=len(content))
    demo = None
    if case_review:
        from scripts.lab_gateway_case_demo import CaseDemo
        demo = CaseDemo(scope)
    key = Ed25519PrivateKey.generate()
    spool = CompletionSpool(base / "completion.sqlite", [scope], key)
    spool.initialize()
    captures = []
    disposition = ["complete"]

    async def application(request_scope, receive, send):
        await receive()
        payload = file.read_bytes()
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-length", str(len(payload)).encode())]})
        if demo:
            demo.observe_before_body(GATEWAY, scope, request_scope["state"]["secops_capture_id"])
        if disposition[0] == "partial":
            await send({"type": "http.response.body", "body": payload[:3], "more_body": True})
            return
        await send({"type": "http.response.body", "body": payload})

    sink = demo.lab.pipeline if demo else lambda capture: captures.append(capture.request_record())
    app = RequestCaptureMiddleware(application, sink,
                                   completion_spool=spool)
    with loopback_http(app, http="h11") as upstream, httpx.Client(trust_env=False, timeout=5) as client:
        gateway = "http://127.0.0.1:" + str(FRONT)
        (base / "nginx.conf").write_text(render(GATEWAY, scope, ASSET, FRONT, urlsplit(upstream).port))
        (base / "ready").touch()
        deadline = time.monotonic() + 8
        while True:
            try:
                first = client.get(gateway + ASSET)
                break
            except httpx.ConnectError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.1)
        second = client.get(gateway + ASSET)
        assert all(r.status_code == 200 and r.content == content and "X-Capture-Id" not in r.headers
                   for r in (first, second))
        assert client.head(gateway + ASSET).status_code == 405
        assert client.get(gateway + "/other").status_code == 403
        disposition[0] = "partial"
        try:
            partial = client.get(gateway + ASSET)
            assert partial.status_code != 200 or len(partial.content) != len(content)
        except httpx.RemoteProtocolError:
            pass
    (base / "finish").touch()
    deadline = time.monotonic()+8
    while not (base / "closed").is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError("owned NGINX journal did not close")
        time.sleep(.1)

    log = base / "capture-link.jsonl"
    raw = log.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]
    if demo:
        captures = sorted([json.loads(p.read_bytes()) for p in demo.lab.pipeline.directory.glob("*.json")],
                          key=lambda r:r["observed_at"])
    assert len(rows) == 5 and len(captures) == 3
    assert all(set(r) == KEYS for r in rows)
    assert all(s not in raw for s in (b"127.0.0", b"fixture.css", b"base.css", b"/other", b"green"))
    assert len({r["edge"] for r in rows}) == 5
    successful = set()
    wrong_pair = 0
    for index, capture in enumerate(captures[:2]):
        row, = [r for r in rows if r["capture"] == capture["request_id"]]
        proof = verify_link(log, sha(raw), row["edge"], gateway=GATEWAY, database=spool.database,
                            record=capture, scope=scope, pinned_key=key.public_key())
        assert proof["file_sha256"] == sha(content)
        successful.add(row["edge"])
        try:
            verify_link(log, sha(raw), row["edge"], gateway=GATEWAY, database=spool.database,
                        record=captures[1-index], scope=scope, pinned_key=key.public_key())
        except ValueError:
            wrong_pair += 1
    assert wrong_pair == 2
    for row in rows:
        if row["edge"] in successful:
            continue
        try:
            verify_link(log, sha(raw), row["edge"], gateway=GATEWAY, database=spool.database,
                        record=captures[-1], scope=scope, pinned_key=key.public_key())
        except ValueError:
            continue
        raise AssertionError("unexpected verification of an incomplete or denied response")
    result = {"gateway_rows": len(rows), "unique_gateway_ids": len({r["edge"] for r in rows}),
            "upstream_captures": len(captures), "verified_normal_gets": len(successful),
            "denied_unverified": 2, "interrupted_upstream_unverified": 1, "crossed_normal_pairs_unverified": wrong_pair,
            "returned_capture_header": False,
            "network": "shared isolated loopback only", "nginx_image": NGINX, "backend_image": BACKEND}
    if demo:
        result["incident_review"] = demo.check(scope,key,spool,GATEWAY,sha(raw),raw,rows,captures)
    return result


def run(*, case_review=False):
    # No image pulls, no Docker socket in containers, no exposed ports or host network.
    def docker(args, **kw):
        return subprocess.run(["docker", *args], check=True, timeout=90, capture_output=True, text=True, **kw)
    def flags():
        return ["--pull", "never", "--log-driver", "none", "--no-healthcheck", "--rm"]
    with tempfile.TemporaryDirectory(prefix="owned-nginx-receipt-") as tmp:
        data = Path(tmp) / "lab"
        data.mkdir(mode=0o700)
        backend_id = Path(tmp) / "backend.cid"
        lab = ["--mount", f"type=bind,source={data},target=/lab"]
        os.chmod(tmp, 0o700)
        name = "owned-nginx-receipt-" + secrets.token_hex(8)
        ref = docker(["run", *flags(), "-d", "--name", name, "--network", "none", *lab,
                      "--entrypoint", "sh", NGINX, "-c", START]).stdout.strip()
        try:
            result = docker(["run", *flags(), "--cidfile", str(backend_id), "--network", "container:" + ref, "--user", "0:0",
                      "--mount", f"type=bind,source={ROOT},target=/src,readonly", *lab, "-w", "/src",
                      "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "APP_ENVIRONMENT=test", "--entrypoint", "python",
                      BACKEND, "-m", "scripts.lab_nginx_capture_link_demo", "--inside", *(["--case-review"] if case_review else [])])
            return json.loads(result.stdout)
        except subprocess.CalledProcessError as error:
            # Only the controlled demo stack is reported, with no user input, HTTP records or secrets.
            raise RuntimeError(error.stderr[-1800:]) from None
        finally:
            owned = [ref]
            if backend_id.is_file():
                child = backend_id.read_text().strip()
                if re.fullmatch(r"[a-f0-9]{64}", child):
                    owned.insert(0, child)
            subprocess.run(["docker", "rm", "-f", *owned], check=False, capture_output=True, timeout=20)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--case-review", action="store_true", help="exercise the optional authenticated case endpoint")
    args = cli.parse_args()
    print(json.dumps((inside if args.inside else run)(case_review=args.case_review), sort_keys=True))
