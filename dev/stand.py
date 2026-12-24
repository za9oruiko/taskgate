"""Starts the real servers without Docker: PostgreSQL, Keycloak, Open Policy Agent, Gitea.

python -m dev.stand          run TaskGate on http://127.0.0.1:8000 until Ctrl+C
"""

import contextlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx
import pgserver
import psycopg
import uvicorn

from company.seed_gitea import seed
from dev.binaries import fetch, java_home
from taskgate.app import create_app
from taskgate.config import Settings
from taskgate.migrate import migrate

ROOT = Path(__file__).resolve().parents[1]
CLIENTS = ("support-agent", "analyst-agent", "engineering-agent", "dispatcher", "newsletter-tool")
PEOPLE = ("olivia", "adam", "bianca", "victor")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(check, what: str, seconds=90):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(httpx.HTTPError, OSError):
            if result := check():
                return result
        time.sleep(0.1)
    raise TimeoutError(f"{what} did not start")


@dataclass
class Stand:
    settings: Settings
    admin_dsn: str  # Superuser, for checks that must not go through the gateway
    gitea_admin: tuple[str, str]
    secrets: dict[str, str]
    home: Path

    def database(self, name: str) -> str:
        return self.admin_dsn.replace("/postgres?", f"/{name}?")

    def token(self, client: str) -> str:
        reply = httpx.post(
            f"{self.settings.keycloak_url}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials"},
            auth=(client, self.secrets[client]),
            timeout=10,
            trust_env=False,
        )
        return reply.raise_for_status().json()["access_token"]


@contextlib.contextmanager
def process(command: list, home: Path, name: str, env: dict | None = None):
    clean = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    with (home / f"{name}.log").open("wb") as log:
        child = subprocess.Popen(
            [str(part) for part in command], env=clean | (env or {}), cwd=home, stdout=log, stderr=log
        )
    try:
        yield child
    finally:
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


@contextlib.contextmanager
def opa(home: Path, folder: Path = ROOT / "policy"):
    port = free_port()
    command = [fetch("opa"), "run", "--server", "--disable-telemetry", "--log-level=error"]
    with process([*command, f"--addr=127.0.0.1:{port}", "--bundle", folder], home, f"opa-{port}"):
        url = f"http://127.0.0.1:{port}"
        wait_for(lambda: httpx.get(f"{url}/health?bundles", trust_env=False).is_success, "Open Policy Agent")
        yield url


@contextlib.contextmanager
def keycloak(home: Path, public_url: str, known: dict[str, str]):
    port, health = free_port(), free_port()
    folder = home / "keycloak"
    shutil.copytree(fetch("keycloak"), folder, symlinks=True)
    (folder / "data/import").mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "keycloak/taskgate-realm.json", folder / "data/import")
    env = {"JAVA_HOME": str(java_home()), "TG_PUBLIC_URL": public_url, "JAVA_OPTS_APPEND": "-Xmx512m"}
    env |= {f"{c.upper().replace('-', '_')}_SECRET": known[c] for c in CLIENTS}
    env |= {f"{p.upper()}_PASSWORD": known[p] for p in PEOPLE} | {"TG_CONSOLE_SECRET": known["console"]}
    command = [folder / "bin/kc.sh", "start-dev", "--import-realm", "--db=dev-mem", "--health-enabled=true"]
    command += [f"--http-port={port}", "--http-host=127.0.0.1", f"--http-management-port={health}"]
    with process(command, home, "keycloak", env):
        realm = f"http://127.0.0.1:{port}/realms/taskgate"
        wait_for(lambda: httpx.get(realm, trust_env=False).is_success, "Keycloak")
        yield realm


@contextlib.contextmanager
def gitea(home: Path):
    port, program, password = free_port(), fetch("gitea"), secrets.token_hex(20)
    folder = home / "gitea"
    folder.mkdir()
    url = f"http://127.0.0.1:{port}"
    (folder / "app.ini").write_text(f"""
RUN_MODE = prod
WORK_PATH = {folder}
[server]
HTTP_ADDR = 127.0.0.1
HTTP_PORT = {port}
ROOT_URL = {url}/
DISABLE_SSH = true
OFFLINE_MODE = true
[database]
DB_TYPE = sqlite3
PATH = {folder}/gitea.db
[security]
INSTALL_LOCK = true
SECRET_KEY = {secrets.token_hex(32)}
[service]
DISABLE_REGISTRATION = true
REQUIRE_SIGNIN_VIEW = true
[actions]
ENABLED = false
[log]
LEVEL = error
""")
    config = ["--config", folder / "app.ini"]
    for step in (["migrate"], ["admin", "user", "create", "--admin", "--username", "root-admin", "--password",
                 password, "--email", "admin@example.com", "--must-change-password=false"]):  # fmt: skip
        subprocess.run([program, *config, *step], check=True, capture_output=True)
    with process([program, *config, "web"], home, "gitea"):
        yield url, ("root-admin", password), seed(url, "root-admin", password)


@contextlib.contextmanager
def postgres(home: Path):
    server = pgserver.get_server(home / "pg", cleanup_mode="delete")
    try:
        admin = server.get_uri()
        words = {
            r: secrets.token_hex(16) for r in ("tg_owner", "tg_app", "shop_owner", "shop_gate", "shop_report")
        }
        with psycopg.connect(admin, autocommit=True) as db:
            for role, word in words.items():
                db.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{word}'")
            for name, owner in (("taskgate", "tg_owner"), ("shop", "shop_owner")):
                db.execute(f"CREATE DATABASE {name} OWNER {owner}")
                db.execute(f"REVOKE ALL ON DATABASE {name} FROM PUBLIC")
            db.execute("GRANT CONNECT ON DATABASE taskgate TO tg_app")
            db.execute("GRANT CONNECT ON DATABASE shop TO shop_gate, shop_report")
            db.execute("ALTER ROLE shop_report SET temp_file_limit = '50MB'")

        def dsn(role, name):
            return admin.replace("postgres:@", f"{role}:{words[role]}@").replace("/postgres?", f"/{name}?")

        migrate(dsn("tg_owner", "taskgate"))
        with psycopg.connect(dsn("shop_owner", "shop")) as db:
            db.execute((ROOT / "company/shop.sql").read_text())
        yield admin, dsn
    finally:
        server.cleanup()


@contextlib.contextmanager
def backing_services(public_url: str):
    """Everything except the gateway."""
    home = Path(tempfile.mkdtemp(prefix="taskgate-"))
    known = {name: secrets.token_urlsafe(24) for name in (*CLIENTS, *PEOPLE, "console")}
    try:
        with ThreadPoolExecutor() as pool, contextlib.ExitStack() as stack:
            # Keycloak is the slow one, so the others start next to it.
            wants = [postgres(home), opa(home), keycloak(home, public_url, known), gitea(home)]
            starts = [pool.submit(manager.__enter__) for manager in wants]
            failed = None
            for manager, start in zip(wants, starts, strict=True):
                try:
                    start.result()
                    stack.push(manager.__exit__)
                except Exception as error:
                    failed = error
            if failed:
                raise failed
            (admin, dsn), rules, realm, (forge, forge_admin, bot) = (s.result() for s in starts)
            settings = Settings(
                dsn=dsn("tg_app", "taskgate"), shop_dsn=dsn("shop_gate", "shop"),
                report_dsn=dsn("shop_report", "shop"), opa_url=rules, gitea_url=forge, gitea_token=bot,
                issuer=realm, keycloak_url=realm, public_url=public_url, console_secret=known["console"],
            )  # fmt: skip
            yield Stand(settings, admin, forge_admin, known, home)
    finally:
        shutil.rmtree(home, ignore_errors=True)


@contextlib.contextmanager
def gateway(settings: Settings, port: int = 0):
    """TaskGate in a thread of this process, by default on the port of its public URL."""
    port = port or int(settings.public_url.rsplit(":", 1)[1])
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        wait_for(lambda: httpx.get(f"http://127.0.0.1:{port}/api/me", trust_env=False), "TaskGate", 20)
        yield app
    finally:
        server.should_exit = True
        thread.join(10)


def main() -> None:
    url = "http://127.0.0.1:8000"
    print("Starting PostgreSQL, Keycloak, Open Policy Agent and Gitea ...", flush=True)
    with backing_services(url) as stand, gateway(stand.settings):
        out = ROOT / "out/stand.json"
        out.parent.mkdir(exist_ok=True)
        with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
            json.dump(
                {
                    "secrets": stand.secrets,
                    "token_url": f"{stand.settings.keycloak_url}/protocol/openid-connect/token",
                },
                file,
            )
        print(f"\nConsole: {url}\n")
        for name, can in (("olivia", "stops tasks and agents"), ("adam", "approves or rejects")):
            print(f"  {name:8} {stand.secrets[name]}   {can}")
        print(
            "\nSecond terminal: python -m demo.dispatcher | python -m demo.agent\nCtrl+C stops everything.",
            flush=True,
        )
        with contextlib.suppress(KeyboardInterrupt):
            while True:
                time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
