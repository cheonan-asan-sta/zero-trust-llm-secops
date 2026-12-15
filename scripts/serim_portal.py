"""Run the Serim Logistics employee portal with WordPress and local SecOps."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4
from zipfile import ZipFile

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.services.wordpress_login_evidence import WordPressLoginTrust
from scripts.run_wordpress_login_delivery_acceptance import (
    SUBJECT,
    TENANT,
    analysis_api,
    delivery_environment,
    local_port,
    wait_healthy,
)
from scripts.run_wordpress_login_evidence import append_access, ms, ordinary_form
from scripts.wordpress_login_collector import WordPressLoginCollector

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PORTAL = FIXTURES / "serim_portal"
WP_RELEASE = "3757aa0f30e5e6f9952bcd08ca02c82f15b5fd25fb0cc6f9a8bc437af5a8f09f"
SETTINGS = """<?php
define('DB_NAME', 'serim_wp');
define('DB_USER', 'root');
define('DB_PASSWORD', getenv('WP_REF_SECRET'));
define('DB_HOST', '127.0.0.1:' . getenv('SERIM_DB_PORT'));
define('WP_HOME', getenv('SERIM_ORIGIN'));
define('WP_SITEURL', WP_HOME);
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('DISABLE_WP_CRON', true);
define('DISALLOW_FILE_MODS', true);
define('AUTOMATIC_UPDATER_DISABLED', true);
$table_prefix = 'wp_';
require __DIR__ . '/wp-settings.php';
"""


def write_json(path: Path, value) -> None:
    pending = path.with_suffix(".new")
    pending.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    pending.replace(path)


def read_local_accounts(state: Path) -> dict[str, str]:
    file = state / "accounts.json"
    names = {"database", "employee", "operator", "restricted", "dispatch"}
    try:
        values = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        values = {}
    known = set(values)
    if known not in (set(), names - {"dispatch"}, names) or any(
        not isinstance(value, str) or len(value) != 36
        or any(char not in "0123456789abcdef" for char in value) for value in values.values()
    ):
        raise ValueError("Invalid local portal account state")
    if known != names:
        values.update({name: token_hex(18) for name in names - known})
        write_json(file, values)
    return values


def checked_wordpress(package: Path, state: Path) -> Path:
    wordpress = state / "wordpress"
    if not (wordpress / "wp-settings.php").exists():
        with package.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != WP_RELEASE:
                raise ValueError("WordPress 6.6.1 archive checksum mismatch")
        with ZipFile(package) as archive:
            archive.extractall(state)
    (wordpress / "wp-config.php").write_text(SETTINGS, encoding="utf-8")
    plugins = wordpress / "wp-content" / "mu-plugins"
    plugins.mkdir(exist_ok=True)
    hook = (FIXTURES / "wordpress_login_telemetry.php").read_text(encoding="utf-8")
    hook = hook.replace("dirname(__DIR__)", "getenv('SERIM_RUN_DIR')")
    (plugins / "serim-login-telemetry.php").write_text(hook, encoding="utf-8")
    (plugins / "serim-account-policy.php").write_bytes((PORTAL / "account-policy.php").read_bytes())
    return wordpress


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_for_port(process: subprocess.Popen, port: int) -> None:
    until = monotonic() + 24
    while monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError("The native portal service stopped before becoming ready")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return
        except OSError:
            sleep(0.15)
    raise RuntimeError("The native portal service did not become ready")


def start_wordpress(stack, args, state, accounts, bridge, origin):
    wordpress = checked_wordpress(args.package, state)
    database = state / "database"
    db_port = local_port()
    php_port = local_port()
    mysql = args.xampp / "mysql" / "bin"
    php = args.xampp / "php"
    env = dict(
        os.environ,
        MYSQL_PWD=accounts["database"],
        WP_REF_SECRET=accounts["database"],
        ZT_LOGIN_RESTRICTED=accounts["restricted"],
        ZT_LOGIN_BRIDGE=bridge,
        SERIM_EMPLOYEE_PASSWORD=accounts["employee"],
        SERIM_DISPATCH_PASSWORD=accounts["dispatch"],
        SERIM_OPERATOR_PASSWORD=accounts["operator"],
        SERIM_DB_PORT=str(db_port),
        SERIM_ORIGIN=origin,
        SERIM_RUN_DIR=str(state / "login-telemetry"),
        SERIM_WP_ROOT=str(wordpress),
        SERIM_STUDIO="1" if args.studio else "0",
    )
    env.pop("OPENAI_API_KEY", None)
    output = stack.enter_context((state / "wordpress-service.log").open("wb"))
    opts = {
        "env": env, "stdout": output, "stderr": output,
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
    }

    def checked(command):
        try:
            subprocess.run(command, check=True, timeout=65, **opts)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise RuntimeError(f"{Path(command[0]).name} failed; see wordpress-service.log") from None

    if not (database / "mysql").is_dir():
        checked([
            mysql / "mysql_install_db.exe", f"--datadir={database}",
            f"--password={accounts['database']}", f"--port={db_port}", "--silent",
        ])
    server = subprocess.Popen([
        mysql / "mysqld.exe", "--no-defaults", f"--datadir={database}",
        f"--basedir={args.xampp / 'mysql'}", "--bind-address=127.0.0.1",
        f"--port={db_port}", "--skip-name-resolve", "--max-allowed-packet=32M",
    ], **opts)
    local = [
        "--no-defaults", "--protocol=TCP", "--host=127.0.0.1", f"--port={db_port}", "--user=root",
    ]

    def stop_database():
        if server.poll() is None:
            try:
                subprocess.run(
                    [mysql / "mysqladmin.exe", *local, "shutdown"], timeout=8, check=False, **opts,
                )
                server.wait(timeout=8)
            except subprocess.TimeoutExpired:
                stop(server)

    stack.callback(stop_database)
    wait_for_port(server, db_port)
    checked([mysql / "mysql.exe", *local, "-e", "CREATE DATABASE IF NOT EXISTS serim_wp"])
    php_command = [
        php / "php.exe", "-n", "-d", f"extension_dir={php / 'ext'}",
        "-d", "extension=mysqli", "-d", "extension=mbstring", "-d", "extension=fileinfo",
        "-d", "upload_max_filesize=2M", "-d", "post_max_size=3M",
        "-d", "display_errors=0", "-d", "allow_url_fopen=0",
    ]
    checked([*php_command, PORTAL / "seed.php"])
    native = subprocess.Popen([
        *php_command, "-S", f"127.0.0.1:{php_port}", "-t", wordpress, PORTAL / "router.php",
    ], **opts)
    stack.callback(stop, native)
    wait_for_port(native, php_port)
    return f"http://127.0.0.1:{php_port}"


def portal_delivery(state: Path, temp: Path):
    """Keep the source's identity and spool binding across portal restarts."""
    _port, _key, api_key, _dashboard, _audit, env, _sources, _spool = delivery_environment(temp)
    settings_path = state / "login-sender.json"
    now = datetime.now(UTC)
    if not settings_path.exists():
        private = Ed25519PrivateKey.generate()
        write_json(settings_path, {
            "private_key": private.private_bytes_raw().hex(), "port": local_port(),
            "active_from": (now - timedelta(minutes=5)).isoformat(),
        })
    saved = json.loads(settings_path.read_text(encoding="utf-8"))
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(saved["private_key"]))
    port = saved["port"]
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("Invalid local dashboard port")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", port))
    trust = WordPressLoginTrust(
        tenant_id=TENANT, collector_subject=SUBJECT, active_from=datetime.fromisoformat(saved["active_from"]),
        active_until=now + timedelta(hours=8),
        public_key_pem=key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode(),
    )
    write_json(Path(env["WORDPRESS_LOGIN_TRUST_PATH"]), trust.model_dump(mode="json"))
    env["AUDIT_DB_PATH"] = str(state / "secops-audit.sqlite3")
    data = state / "login-telemetry"
    data.mkdir(exist_ok=True)
    sources = tuple(data / name for name in (
        "zt-login-access.jsonl", "zt-login-auth.jsonl", "zt-login-php-error.log",
    ))
    return port, key, api_key, f"http://127.0.0.1:{port}", env, sources, data / "wordpress-queue.sqlite3"


def supervise_analysis(temp: Path, port: int, env: dict[str, str]):
    finished = Event()

    def serve():
        while not finished.is_set():
            try:
                with analysis_api(temp, port, env) as process:
                    while not finished.wait(0.4) and process.poll() is None:
                        pass
            except OSError:
                print("관제 분석 서버를 재시작합니다.", file=sys.stderr, flush=True)
            finished.wait(1)

    worker = Thread(target=serve, daemon=True)
    worker.start()
    return finished, worker


def collect_logins(dashboard, key, api_key, sources, queue):
    finished = Event()

    def collect():
        with httpx.Client(
            base_url=dashboard, headers={"X-API-Key": api_key}, timeout=3, trust_env=False,
        ) as client:
            collector = WordPressLoginCollector(
                client, queue, tenant=TENANT, subject=SUBJECT, signing_key=key,
            )
            while not finished.is_set():
                try:
                    if sources[0].is_file():
                        collector.collect(*sources)
                        collector.flush_pending()
                except (httpx.RequestError, OSError, ValueError):
                    print("로그 수집을 재시도합니다.", file=sys.stderr, flush=True)
                finished.wait(0.8)

    worker = Thread(target=collect, daemon=True)
    worker.start()
    return finished, worker


def handler_class(origin, upstream, bridge, dashboard, access_log, *, studio=False):
    public_host = urlsplit(origin).netloc

    class PortalHandler(BaseHTTPRequestHandler):
        def output(self, status, body, media, request_id=None, headers=()):
            self.send_response(status)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            preview = studio and media.startswith("text/html")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'self'; form-action 'self'; "
                "frame-ancestors 'none'; base-uri 'none'"
                + ("; script-src 'self'; connect-src 'self'" if preview else ""),
            )
            if request_id is not None:
                self.send_header("X-Request-ID", request_id)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != public_host:
                self.output(400, b"", "text/plain")
            elif studio and self.path == "/receipt.js":
                self.output(200, (PORTAL / "receipt.js").read_bytes(), "text/javascript; charset=utf-8")
            elif self.path == "/portal.css":
                self.output(200, (PORTAL / "portal.css").read_bytes(), "text/css; charset=utf-8")
            elif self.path in ("/monitor", "/monitor/documents"):
                route = "/#portal-activity" if self.path.endswith("/documents") else "/"
                self.output(303, b"", "text/plain", headers=(("Location", dashboard + route),))
            else:
                self.forward()

        def do_POST(self):
            if self.headers.get("Host") != public_host or self.headers.get("Origin") != origin:
                self.output(403, b"", "text/plain")
                return
            self.forward()

        def forward(self):
            parsed = urlsplit(self.path)
            login = self.path == "/wp-login.php" and self.command == "POST"
            if parsed.scheme or parsed.netloc or (parsed.path != "/" and not login):
                self.output(404, b"", "text/plain")
                return
            length = self.headers.get("Content-Length", "0")
            if not length.isascii() or not length.isdigit() or len(length) > 8:
                self.output(400, b"", "text/plain")
                return
            if int(length) > (1024 if login else 2300000):
                self.output(413, b"", "text/plain")
                return
            body = self.rfile.read(int(length)) if self.command == "POST" else None
            if login and not ordinary_form(body or b""):
                self.output(303, b"", "text/plain", headers=(
                    ("Location", "/?view=login&notice=login_failed"),
                ))
                return
            request_id = uuid4().hex
            started = ms()
            try:
                with httpx.Client(base_url=upstream, timeout=12, trust_env=False) as client:
                    response = client.request(self.command, self.path, content=body, headers={
                        "Host": public_host,
                        "Cookie": self.headers.get("Cookie", ""),
                        "Content-Type": self.headers.get("Content-Type", ""),
                        "X-Request-ID": request_id,
                        "X-Fixture-Bridge": bridge,
                    })
                if login:
                    if response.status_code not in (200, 302):
                        self.output(503, b"", "text/plain", request_id)
                        return
                    append_access(access_log, {
                        "request_id": request_id, "start_ms": started, "end_ms": ms(),
                        "route": "/wp-login.php", "method": "POST", "ordinary_form": True,
                        "status": response.status_code, "size": len(response.content),
                    })
                    cookies = [
                        ("Set-Cookie", value) for value in response.headers.get_list("set-cookie")
                        if value.startswith("wordpress_")
                    ]
                    logged_in = response.status_code == 302 and any(
                        value.startswith("wordpress_logged_in_") for _, value in cookies
                    )
                    suffix = "/?view=workspace" if logged_in else (
                        "/?view=login&notice=login_failed&ref=" + request_id
                    )
                    self.output(303, b"", "text/plain", request_id, [
                        *cookies, ("Location", suffix),
                    ])
                    return
            except (httpx.RequestError, OSError):
                self.output(503, b"", "text/plain", request_id)
                return
            headers = []
            for name in ("content-disposition", "set-cookie", "location"):
                headers.extend((name, value) for value in response.headers.get_list(name))
            self.output(
                response.status_code, response.content,
                response.headers.get("content-type", "text/plain"), request_id, headers,
            )

        def log_message(self, *_args):
            pass

    return PortalHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--xampp", type=Path, default=Path("C:/xampp"))
    parser.add_argument("--state", type=Path, default=Path("runtime/serim-portal"))
    parser.add_argument("--port", type=int, default=51956)
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--stop", type=Path)
    parser.add_argument("--studio", action="store_true", help="Enable local device-risk rehearsal")
    parser.add_argument("--studio-mtls", action="store_true", help="Mutually authenticate the local control link")
    parser.add_argument("--studio-openai", action="store_true", help="Allow a manual paid advisory per rehearsal")
    parser.add_argument("--studio-openai-env", type=Path, help="Local .env file for manual advisory only")
    args = parser.parse_args()
    if args.studio_mtls and not args.studio:
        parser.error("--studio-mtls requires --studio")
    if args.studio_openai_env and not (args.studio_openai and args.studio_openai_env.is_file()):
        parser.error("--studio-openai-env requires --studio-openai and a local file")
    if args.studio_openai and not (args.studio and (args.studio_openai_env or os.environ.get("OPENAI_API_KEY"))):
        parser.error("--studio-openai requires --studio and an OpenAI configuration")
    if args.studio and args.state.resolve() == Path("runtime/serim-portal").resolve():
        parser.error("Use a separate --state directory for studio rehearsals")
    args.package, args.xampp = args.package.resolve(), args.xampp.resolve()
    state = args.state.resolve()
    state.mkdir(parents=True, exist_ok=True)
    origin = f"http://127.0.0.1:{args.port}"
    with ExitStack() as stack:
        lease = stack.enter_context((state / ".lock").open("a+b"))
        if os.name == "nt":
            import msvcrt
            lease.seek(0)
            msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        temp = Path(stack.enter_context(TemporaryDirectory(prefix="run-", dir=state)))
        accounts = read_local_accounts(state)
        bridge = token_hex(32)
        port, key, api_key, dashboard, env, sources, queue = portal_delivery(state, temp)
        upstream = start_wordpress(stack, args, state, accounts, bridge, origin)
        if args.studio:
            # First WordPress bootstrap may exceed the dashboard's normal read
            # timeout. Do not publish readiness until the journal is usable.
            warmup = httpx.get(
                upstream + "/_serim/audit", headers={"X-Fixture-Bridge": bridge},
                timeout=20, trust_env=False,
            )
            if warmup.status_code != 200 or "studio" not in warmup.json():
                raise RuntimeError("Studio journal failed its startup check")
        profile = temp / "portal-activity.json"
        backend = urlsplit(upstream).port
        if args.studio_mtls:
            from scripts.serim_mtls import studio_channel

            backend = stack.enter_context(studio_channel(temp, backend, bridge))
        write_json(profile, {
            "mtls": args.studio_mtls,
            "backend_port": backend, "tenant_id": TENANT, "bridge": bridge,
            "studio": args.studio, "advisory": args.studio_openai,
        })
        env["SERIM_PORTAL_ACTIVITY_PROFILE"] = str(profile)
        env.pop("SERIM_STUDIO_OPENAI_FILE", None)
        if not args.studio_openai or args.studio_openai_env:
            env.pop("OPENAI_API_KEY", None)
        if args.studio_openai_env:
            env["SERIM_STUDIO_OPENAI_FILE"] = str(args.studio_openai_env.resolve())
        stop_analysis, analysis_worker = supervise_analysis(temp, port, env)

        def stop_supervisor():
            stop_analysis.set()
            analysis_worker.join(timeout=17)

        stack.callback(stop_supervisor)
        with httpx.Client(base_url=dashboard, trust_env=False) as client:
            wait_healthy(client)
        finished, worker = collect_logins(dashboard, key, api_key, sources, queue)

        def stop_collector():
            finished.set()
            worker.join(timeout=8)

        stack.callback(stop_collector)
        handler = handler_class(origin, upstream, bridge, dashboard, sources[0], studio=args.studio)
        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", args.port), handler))
        server.timeout = 0.4
        details = {"portal": origin, "dashboard": dashboard, "dashboard_key": api_key}
        if args.ready:
            write_json(args.ready, details)
        print(f"Portal: {origin}\nDashboard: {dashboard}\nLocal credentials: {state / 'accounts.json'}")
        if not args.ready:
            print(f"Dashboard API key: {api_key}")
        try:
            while not args.stop or not args.stop.exists():
                server.handle_request()
        except KeyboardInterrupt:
            pass
        finally:
            if args.ready:
                args.ready.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
