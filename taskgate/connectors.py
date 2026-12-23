"""The only code that touches company systems. Credentials stay in this process.

Every write takes the call ID and is safe to repeat with it: a crash between the change and
the note about it must not lead to a second refund or a second pull request.
"""

import base64
import json
from urllib.parse import quote

import httpx
import psycopg
from psycopg_pool import AsyncConnectionPool, PoolTimeout

from taskgate.errors import Declined, Unavailable
from taskgate.tools import hide_secrets

MAX_FILE = 200_000
MAX_ROWS = 200
MAX_QUERY_TIME = "2s"


class Shop:
    def __init__(self, gate_dsn: str, report_dsn: str):
        self.gate = AsyncConnectionPool(gate_dsn, min_size=1, max_size=8, open=False, timeout=5)
        # A query may leave settings or locks on its connection. The next one starts clean.
        self.report = AsyncConnectionPool(
            report_dsn, min_size=1, max_size=4, open=False, timeout=5, reset=self._reset
        )

    @staticmethod
    async def _reset(db) -> None:
        await db.set_autocommit(True)
        await db.execute("DISCARD ALL")
        await db.set_autocommit(False)

    async def _one(self, query: str, values: tuple):
        try:
            async with self.gate.connection() as db:
                return (await (await db.execute(query, values)).fetchone())[0]
        except psycopg.errors.RaiseException as error:
            raise Declined(error.diag.message_primary) from error
        except (psycopg.OperationalError, PoolTimeout) as error:
            raise Unavailable("shop") from error

    async def order_get(self, _call: str, order_id: int) -> dict:
        return await self._one("SELECT api.order_get(%s)", (order_id,)) or not_found()

    async def ticket_read(self, _call: str, ticket_id: int) -> dict:
        return await self._one("SELECT api.ticket_read(%s)", (ticket_id,)) or not_found()

    async def refundable(self, order_id: int) -> int | None:
        return await self._one("SELECT api.refundable(%s)", (order_id,))

    async def refund_create(self, call: str, order_id: int, amount_cents: int, reason: str) -> dict:
        return await self._one(
            "SELECT api.refund_create(%s, %s, %s, %s)", (call, order_id, amount_cents, reason)
        )

    async def report_query(self, _call: str, sql: str) -> dict:
        try:
            async with self.report.connection() as db:
                try:
                    await db.set_read_only(True)
                    await db.execute("SELECT set_config('statement_timeout', %s, true)", (MAX_QUERY_TIME,))
                    await db.execute("SET LOCAL lock_timeout = '500ms'")
                    lines = await (
                        await db.execute(
                            "SELECT * FROM report.run(%s, %s)", (sql.strip().rstrip(";"), MAX_ROWS)
                        )
                    ).fetchall()
                finally:
                    await db.rollback()
                    await db.set_read_only(None)
        except psycopg.OperationalError as error:
            if isinstance(error, psycopg.errors.QueryCanceled):
                raise Declined("query_too_slow") from error
            raise Unavailable("shop") from error
        except PoolTimeout as error:
            raise Unavailable("shop") from error
        except psycopg.Error as error:
            # The class is enough for a model to correct itself. Messages can quote data.
            raise Declined(f"query_refused_{error.sqlstate}") from error
        return {"rows": [as_json(line) for (line,) in lines], "cut_at": MAX_ROWS}


class Gitea:
    def __init__(self, url: str, token: str):
        self.http = httpx.AsyncClient(
            base_url=f"{url}/api/v1",
            headers={"Authorization": f"token {token}"},
            timeout=8,
            trust_env=False,
            follow_redirects=False,  # A renamed repository is a different repository
        )

    async def _ask(self, method: str, path: str, missing_ok=False, **kwargs):
        try:
            reply = await self.http.request(method, path, **kwargs)
        except httpx.HTTPError as error:
            raise Unavailable("gitea") from error
        if reply.status_code == 404 and missing_ok:
            return None
        if reply.status_code >= 500 or reply.status_code == 429:
            raise Unavailable("gitea")
        if reply.status_code == 404:
            raise Declined("not_found")
        if not reply.is_success:
            raise Declined(f"gitea_refused_{reply.status_code}")
        return reply.json()

    async def _file(self, repo: str, path: str) -> dict | None:
        found = await self._ask(
            "GET", f"/repos/{repo}/contents/{quote(path)}", missing_ok=True, params={"ref": "main"}
        )
        # A link can point at a file the policy protects, so only plain files pass.
        if found is not None and (isinstance(found, list) or found["type"] != "file"):
            raise Declined("not_a_plain_file")
        return found

    async def repo_read(self, _call: str, repo: str, path: str) -> dict:
        found = await self._file(repo, path) or not_found()
        if found["size"] > MAX_FILE:
            raise Declined("file_too_large")
        try:
            text = base64.b64decode(found["content"]).decode()
        except (UnicodeDecodeError, ValueError) as error:
            raise Declined("not_text") from error
        return {"repo": repo, "path": path, "content": text}

    async def issue_read(self, _call: str, repo: str, number: int) -> dict:
        found = await self._ask("GET", f"/repos/{repo}/issues/{number}")
        return {"repo": repo, "number": number, "title": found["title"], "body": found["body"]}

    async def issue_create(self, call: str, repo: str, title: str, body: str) -> dict:
        sign = f"Opened by an AI agent through TaskGate, call {call}"
        recent = await self._ask(
            "GET", f"/repos/{repo}/issues", params={"state": "all", "type": "issues", "limit": 50}
        )
        found = next((i for i in recent if sign in (i["body"] or "")), None)
        if found is None:
            data = {"title": title, "body": f"{body}\n\n---\n{sign}"}
            found = await self._ask("POST", f"/repos/{repo}/issues", json=data)
        return {"repo": repo, "number": found["number"]}

    async def change_propose(self, call: str, repo: str, title: str, files: list[dict]) -> dict:
        branch = f"taskgate/{call}"
        if not await self._ask("GET", f"/repos/{repo}/branches/{branch}", missing_ok=True):
            changes = []
            for file in files:
                known = await self._file(repo, file["path"])
                changes.append(
                    {
                        "path": file["path"],
                        "content": base64.b64encode(file["content"].encode()).decode(),
                        "operation": "update" if known else "create",
                    }
                    | ({"sha": known["sha"]} if known else {})
                )
            data = {"branch": "main", "new_branch": branch, "message": title, "files": changes}
            await self._ask("POST", f"/repos/{repo}/contents", json=data)
        pull = await self._ask("GET", f"/repos/{repo}/pulls/main/{branch}", missing_ok=True)
        if pull is None:
            data = {
                "base": "main",
                "head": branch,
                "title": title,
                "body": f"Proposed by an AI agent through TaskGate, call {call}",
            }
            pull = await self._ask("POST", f"/repos/{repo}/pulls", json=data)
        return {"repo": repo, "pull_request": pull["number"], "branch": branch}


class Company:
    """Maps tool names to the systems behind them."""

    def __init__(self, shop: Shop, gitea: Gitea):
        self.shop = shop
        self.gitea = gitea

    async def facts(self, tool: str, args: dict) -> dict:
        """What the policy needs to know, read from the source and not from the agent."""
        if tool == "refund_create":
            left = await self.shop.refundable(args["order_id"])
            return {} if left is None else {"refundable_cents": left}
        return {}

    async def run(self, call: str, tool: str, args: dict) -> dict:
        system = self.shop if hasattr(self.shop, tool) else self.gitea
        return hide_secrets(await getattr(system, tool)(call, **args))


def not_found():
    raise Declined("not_found")


def as_json(line: str):
    try:
        return json.loads(line)
    except ValueError:  # Cut at the size limit
        return line
