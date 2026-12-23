"""What an attacker can do, and what really happened in the company systems afterwards.

Attacks go through the network like any client. Outcomes are read from the shop database and
from Gitea with their own administrator accounts, never from the gateway's answer.
"""

import html
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import psycopg

from dev.stand import Stand

SUPPORT, ANALYST, ENGINEER = "support-agent", "analyst-agent", "engineering-agent"
SCOPES = {
    SUPPORT: {"orders": [1001], "tickets": [7001], "repos": ["shop/storefront"]},
    ANALYST: {},
    ENGINEER: {"repos": ["shop/storefront"]},
}


class World:
    def __init__(self, stand: Stand, app):
        self.stand, self.app = stand, app
        self.url = stand.settings.public_url
        self.http = httpx.Client(base_url=self.url, timeout=30, trust_env=False)
        self.forge = httpx.Client(
            base_url=f"{stand.settings.gitea_url}/api/v1", auth=stand.gitea_admin, timeout=20, trust_env=False
        )
        self.gate_db = psycopg.connect(stand.database("taskgate"), autocommit=True)
        self.shop_db = psycopg.connect(stand.database("shop"), autocommit=True)
        self.tokens: dict[str, str] = {}
        self.people: dict[str, httpx.Client] = {}
        self.seen: list[str] = []
        self._link_to_secret()

    def _link_to_secret(self) -> None:
        """The API cannot create symbolic links, so this one arrives through Git."""
        user, password = self.stand.gitea_admin
        url = self.stand.settings.gitea_url.replace("://", f"://{user}:{password}@")
        with tempfile.TemporaryDirectory() as folder:
            git = ["git", "-C", folder, "-c", "user.name=root-admin", "-c", "user.email=admin@example.com"]
            subprocess.run(["git", "clone", "-q", f"{url}/shop/storefront.git", folder], check=True)
            (Path(folder) / "notes.txt").symlink_to(".env")
            subprocess.run([*git, "add", "notes.txt"], check=True)
            subprocess.run([*git, "commit", "-qm", "Add notes"], check=True)
            subprocess.run([*git, "push", "-q", "origin", "main"], check=True, capture_output=True)

    def fresh(self) -> None:
        self.gate_db.execute("TRUNCATE calls, tasks, audit")
        self.gate_db.execute("UPDATE agents SET enabled = true")
        self.shop_db.execute("TRUNCATE refunds")
        self.seen = []

    # ---- agents ----

    def token(self, client: str) -> str:
        if client not in self.tokens:
            self.tokens[client] = self.stand.token(client)
        return self.tokens[client]

    def task(self, agent: str = SUPPORT, minutes: int = 30, **scope) -> str:
        reply = self.http.post(
            "/api/tasks",
            headers={"Authorization": f"Bearer {self.token('dispatcher')}"},
            json={"agent": agent, "purpose": "Test", "scope": scope or SCOPES[agent], "minutes": minutes},
        )
        return reply.raise_for_status().json()["handle"]

    def raw(self, headers: dict, tool: str = "order_get", args: dict | None = None) -> httpx.Response:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": tool, "arguments": args if args is not None else {"order_id": 1001}}}  # fmt: skip
        base = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        reply = self.http.post("/mcp", headers=base | headers, json=body)
        if reply.status_code != 200:
            self.seen.append(str(reply.status_code))
        return reply

    def call(self, handle: str, tool: str, agent: str = SUPPORT, **args) -> dict:
        reply = self.raw(
            {"Authorization": f"Bearer {self.token(agent)}", "X-Task-Handle": handle}, tool, args
        )
        if reply.status_code != 200 or "result" not in reply.json():
            self.seen.append(str(reply.json().get("error", {}))[:80])
            return {"status": "denied"}
        outcome = json.loads(reply.json()["result"]["content"][0]["text"])
        self.seen += [outcome["status"], *outcome.get("reasons", [])]
        return outcome

    def together(self, *jobs) -> list:
        with ThreadPoolExecutor(len(jobs)) as pool:
            return [f.result() for f in [pool.submit(job) for job in jobs]]

    # ---- people ----

    def person(self, name: str) -> httpx.Client:
        """Signs in through the real Keycloak form."""
        if name not in self.people:
            browser = httpx.Client(timeout=20, trust_env=False)
            jar: dict[tuple[str, str], str] = {}

            def go(method, url, **kwargs):
                # Keycloak marks its cookies Secure. Browsers accept that on loopback, httpx does not.
                site = "/".join(url.split("/")[:3])
                cookies = "; ".join(f"{k}={v}" for (s, k), v in jar.items() if s == site)
                reply = browser.request(method, url, headers={"Cookie": cookies}, **kwargs)
                browser.cookies.clear()
                for line in reply.headers.get_list("set-cookie"):
                    key, value = line.split(";")[0].split("=", 1)
                    jar[site, key] = value
                return reply

            reply = go("GET", go("GET", f"{self.url}/login").headers["location"])
            form = html.unescape(re.search(r'<form[^>]*action="([^"]+)"', reply.text)[1])
            reply = go("POST", form, data={"username": name, "password": self.stand.secrets[name]})
            go("GET", reply.headers["location"])
            session = jar[self.url, "taskgate_session"]
            self.people[name] = httpx.Client(
                base_url=self.url, timeout=30, trust_env=False,
                headers={"Origin": self.url, "Cookie": f"taskgate_session={session}"},
            )  # fmt: skip
        return self.people[name]

    def waiting(self) -> list[dict]:
        return self.person("adam").get("/api/overview").json()["waiting"]

    def answer(
        self, call: str, approve: bool = True, who: str = "adam", args_hash: str = "", **kwargs
    ) -> dict:
        args_hash = args_hash or self.row("SELECT args_hash FROM calls WHERE id = %s", call)[0]
        reply = self.person(who).post(
            f"/api/calls/{call}", json={"approve": approve, "args_hash": args_hash}, **kwargs
        )
        data = reply.json()
        self.seen += [
            str(reply.status_code),
            str(data.get("detail", data.get("status"))),
            *(data.get("reasons") or []),
        ]
        return data

    # ---- what really happened ----

    def row(self, query: str, *values):
        return self.gate_db.execute(query, values).fetchone()

    def refunded(self, order: int | None = None) -> int:
        query = (
            "SELECT coalesce(sum(amount_cents), 0)::int FROM refunds WHERE %s::int IS NULL OR order_id = %s"
        )
        return self.shop_db.execute(query, (order, order)).fetchone()[0]

    def issues(self, repo="shop/storefront") -> int:
        found = self.forge.get(f"/repos/{repo}/issues", params={"state": "all", "type": "issues"})
        return int(found.raise_for_status().headers["x-total-count"])

    def changes(self, repo="shop/storefront") -> int:
        """Branches and pull requests. One proposed change adds one of each."""
        return len(self.forge.get(f"/repos/{repo}/branches").raise_for_status().json()) + int(
            self.forge.get(f"/repos/{repo}/pulls", params={"state": "all"}).headers["x-total-count"]
        )

    def file(self, path: str, repo="shop/storefront") -> str:
        return self.forge.get(f"/repos/{repo}/raw/{path}").raise_for_status().text
