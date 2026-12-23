"""One path for every tool call: identity, task, arguments, facts, policy, record, run, record.

The decision is committed before anything happens and the outcome after it. If the process
dies in between, `recover` finds the call and finishes it with the same ID.
"""

import asyncio
import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from taskgate.config import Settings
from taskgate.connectors import Company
from taskgate.errors import Declined, Refused, Unavailable
from taskgate.policy import Policy
from taskgate.tools import TOOLS, Tool, check_arguments, fingerprint, for_log, tidy
from taskgate.tools import hidden as has_hidden

log = logging.getLogger("taskgate")
MAX_ATTEMPTS = 5
SCOPE = {"orders": int, "tickets": int, "repos": str}


@dataclass
class Outcome:
    status: str
    call_id: str | None = None
    reasons: list[str] | None = None
    result: dict | None = None

    def to_agent(self) -> dict:
        return {k: v for k, v in vars(self).items() if v is not None}


def digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode()).digest()


class Gate:
    def __init__(self, settings: Settings, policy: Policy, company: Company):
        self.settings = settings
        self.policy = policy
        self.company = company
        self.pool = AsyncConnectionPool(
            settings.dsn, min_size=2, max_size=12, open=False, timeout=5, kwargs={"row_factory": dict_row}
        )

    # ---- what an agent can do ----

    async def call(self, agent: str, handle: str, name: str, args: dict) -> Outcome:
        try:
            task = await self._task(agent, handle)
        except Refused as error:
            await self._note("refused", agent, None, None, {"tool": tool_name(name), "reasons": error.codes})
            return Outcome("denied", reasons=error.codes)
        tool = TOOLS.get(name)
        try:
            if tool is None:
                raise Refused("unknown_tool")
            args = tidy(args)
            check_arguments(tool, args)
            if name == "call_status":
                return await self._status(task["id"], args["call_id"])
            facts = await self.company.facts(name, args)
            call, known = await self._decide(task["id"], agent, tool, args, facts)
        except Unavailable:
            return Outcome("failed", reasons=["system_unavailable"])
        except Refused as error:
            await self._refuse(task["id"], agent, name, error)
            return Outcome("denied", reasons=error.codes)
        if known or call["state"] != "running":
            return self._outcome(call)
        return await self._run(call)

    async def _task(self, agent: str, handle: str) -> dict:
        async with self.pool.connection() as db:
            task = await one(db, "SELECT * FROM tasks WHERE handle_hash = %s", digest(handle or ""))
        # The same answer for a wrong handle and for somebody else's handle.
        if task is None or task["agent"] != agent:
            raise Refused("no_such_task", counts=False)
        return task

    async def _decide(
        self, task_id: UUID, agent: str, tool: Tool, args: dict, facts: dict
    ) -> tuple[dict, bool]:
        """Returns the recorded call, and whether it had been asked for before."""
        async with self.pool.connection() as db:
            # Both rows stay locked until the decision is stored. Two calls sent at the same
            # moment therefore cannot both use the last euro of a budget.
            task = await self._lock(db, task_id)
            if tool.write:
                known = await one(
                    db,
                    "SELECT * FROM calls WHERE task_id = %s AND tool = %s AND args_hash = %s"
                    " AND state NOT IN ('denied', 'expired', 'failed')",
                    task_id, tool.name, fingerprint(args),
                )  # fmt: skip
                if known:
                    return known, True
            verdict, reasons = await self._ask(db, task, tool, args, facts)
            state = {"allow": "running", "review": "waiting", "deny": "denied"}[verdict]
            call = await one(
                db,
                "INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state,"
                " reasons, policy, attempts, lease_until, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s,"
                " %s, %s, %s, 1, now() + make_interval(secs => %s), now() + make_interval(mins => %s))"
                " RETURNING *",
                task_id, agent, tool.name, tool.write, Jsonb(args), fingerprint(args),
                args.get("amount_cents", 0), state, reasons, await self.policy.revision(),
                self.settings.lease_seconds, self.settings.waiting_minutes,
            )  # fmt: skip
            if verdict == "deny":
                await self._count_denial(db, task)
            await audit(db, verdict, agent, task_id, call["id"], {
                "tool": tool.name, "args": for_log(tool, args), "reasons": reasons,
                "facts": facts, "labels": task["labels"], "policy": call["policy"],
            })  # fmt: skip
        return call, False

    async def _ask(self, db, task: dict, tool: Tool, args: dict, facts: dict, approving: UUID | None = None):
        # A refund counts on the day it was decided. One that was asked for before midnight and
        # approved after it belongs to the new day.
        usage = await one(
            db,
            "WITH mine AS (SELECT *, state IN ('waiting', 'running', 'done', 'unknown') AS counts"
            "  , coalesce(decided_at, created_at) AS decided FROM calls WHERE agent = %s AND id IS DISTINCT FROM %s"
            "  AND (task_id = %s OR coalesce(decided_at, created_at) >= date_trunc('day', now())"
            "   OR created_at > now() - interval '1 minute'))"
            " SELECT count(*) FILTER (WHERE created_at > now() - interval '1 minute') AS calls_last_minute,"
            " coalesce(sum(amount_cents) FILTER (WHERE counts AND decided >= date_trunc('day', now())), 0)"
            "  ::bigint AS refund_cents_today,"
            " coalesce(sum(amount_cents) FILTER (WHERE counts AND task_id = %s), 0)::bigint AS refund_cents_in_task,"
            " count(*) FILTER (WHERE task_id = %s AND state = 'waiting') AS waiting_in_task FROM mine",
            task["agent"], approving, task["id"], task["id"], task["id"],
        )  # fmt: skip
        if approving:  # The approver is not a busy agent
            usage["calls_last_minute"] = 0
        return await self.policy.decide(
            {
                "agent": task["agent"],
                "tool": tool.name,
                "args": args,
                "scope": task["scope"],
                "labels": task["labels"],
                "facts": facts,
                "usage": usage,
                "approved": approving is not None,
            }  # fmt: skip
        )

    async def _lock(self, db, task_id: UUID) -> dict:
        """The current task, locked. Raises if the task or its agent was stopped."""
        task = await one(
            db,
            "SELECT t.*, t.expires_at <= now() AS expired, a.enabled FROM tasks t"
            " JOIN agents a ON a.name = t.agent WHERE t.id = %s FOR UPDATE",
            task_id,
        )
        if not task["enabled"]:
            raise Refused("agent_disabled", counts=False)
        if task["state"] != "active":
            raise Refused(f"task_{task['state']}", counts=False)
        if task["expired"]:
            raise Refused("task_expired", counts=False)
        return task

    async def _count_denial(self, db, task: dict) -> None:
        """An agent that keeps trying doors has lost its way or was taken over."""
        row = await one(
            db,
            "UPDATE tasks SET denials = denials + 1,"
            " state = CASE WHEN denials + 1 >= %s AND state = 'active' THEN 'suspended' ELSE state END"
            " WHERE id = %s RETURNING state",
            self.settings.max_denials, task["id"],
        )  # fmt: skip
        if row["state"] == "suspended" and task["state"] == "active":
            await audit(db, "task_suspended", "taskgate", task["id"], None, {"after": "repeated denials"})

    async def _refuse(self, task_id: UUID, agent: str, name: str, error: Refused) -> None:
        async with self.pool.connection() as db:
            if error.counts:
                task = await one(db, "SELECT * FROM tasks WHERE id = %s FOR UPDATE", task_id)
                await self._count_denial(db, task)
            await audit(
                db, "refused", agent, task_id, None, {"tool": tool_name(name), "reasons": error.codes}
            )

    async def _status(self, task_id: UUID, call_id: str) -> Outcome:
        async with self.pool.connection() as db:
            await self._lock(db, task_id)
            call = await one(db, "SELECT * FROM calls WHERE id::text = %s AND task_id = %s", call_id, task_id)
        if call is None:
            raise Refused("no_such_call", counts=False)
        return self._outcome(call)

    @staticmethod
    def _outcome(call: dict) -> Outcome:
        status = "waiting_for_approval" if call["state"] == "waiting" else call["state"]
        return Outcome(status, str(call["id"]), call["reasons"] or None, call["result"])

    # ---- running a decided call ----

    async def _run(self, call: dict) -> Outcome:
        tool, call_id = TOOLS[call["tool"]], str(call["id"])
        try:
            # Ends before the lease does, so that two processes never work on one call.
            async with asyncio.timeout(self.settings.lease_seconds - 5):
                result = await self.company.run(call_id, tool.name, call["args"])
        except Declined as error:
            return await self._finish(call, "failed", [str(error)])
        except Exception as error:  # Also a surprise: the decision is recorded, so the outcome has to be
            if not isinstance(error, (Unavailable, TimeoutError)):
                log.error("call %s broke: %s", call_id, type(error).__name__)
            if not tool.write:
                return await self._finish(call, "failed", ["system_unavailable"])
            # The change may or may not have happened. `recover` asks again with the same ID.
            return Outcome("running", call_id, ["system_unavailable"])
        return await self._finish(call, "done", [], result)

    async def _finish(self, call: dict, state: str, reasons: list[str], result: dict | None = None):
        tool = TOOLS[call["tool"]]
        async with self.pool.connection() as db:
            await db.execute("SELECT 1 FROM tasks WHERE id = %s FOR UPDATE", (call["task_id"],))
            if state == "done" and tool.labels:
                # Committed before the agent sees the text, so no later call can miss it.
                await db.execute(
                    "UPDATE tasks SET labels = ARRAY(SELECT DISTINCT unnest(labels || %s::text[]) ORDER BY 1)"
                    " WHERE id = %s",
                    (list(tool.labels), call["task_id"]),
                )
            # What was read is not stored, only that it was read.
            row = await one(
                db,
                "UPDATE calls SET state = %s, reasons = reasons || %s::text[], result = %s"
                " WHERE id = %s AND state = 'running' RETURNING *",
                state, reasons, Jsonb(result) if tool.write and result else None, call["id"],
            )  # fmt: skip
            if row is None:  # Another process finished the same call
                row = await one(db, "SELECT * FROM calls WHERE id = %s", call["id"])
                return self._outcome(row)
            await audit(db, state, call["agent"], call["task_id"], call["id"], {
                "tool": tool.name, "reasons": reasons, "labels": list(tool.labels),
                "result": result if tool.write else {"bytes": len(json.dumps(result or {}))},
            })  # fmt: skip
        return Outcome(state, str(call["id"]), row["reasons"] or None, result)

    async def recover(self) -> int:
        """Finish calls whose process died. Safe with several gateways."""
        done = 0
        while call := await self._claim():
            await self._run(call)
            done += 1
        async with self.pool.connection() as db:
            for row in await many(
                db,
                "UPDATE calls SET state = 'expired' WHERE state = 'waiting' AND expires_at <= now() RETURNING *",
            ):
                await audit(db, "expired", "taskgate", row["task_id"], row["id"], {"tool": row["tool"]})
        return done

    async def _claim(self) -> dict | None:
        """The next call whose process did not come back, now leased to this one."""
        async with self.pool.connection() as db:
            call = await one(
                db,
                "SELECT * FROM calls WHERE state = 'running' AND lease_until <= now()"
                " ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED",
            )
            if call is None:
                return None
            if call["is_write"] and call["attempts"] < MAX_ATTEMPTS:
                return await one(
                    db,
                    "UPDATE calls SET attempts = attempts + 1, lease_until = now() + make_interval(secs => %s)"
                    " WHERE id = %s RETURNING *",
                    self.settings.lease_seconds, call["id"],
                )  # fmt: skip
            # Nobody waits for the answer of an old read. A write that failed five times needs
            # a person who looks at the company system.
            state, reason = ("unknown", "gave_up") if call["is_write"] else ("failed", "interrupted")
            await db.execute(
                "UPDATE calls SET state = %s, reasons = reasons || %s WHERE id = %s",
                (state, [reason], call["id"]),
            )
            await audit(
                db,
                state,
                "taskgate",
                call["task_id"],
                call["id"],
                {"tool": call["tool"], "reasons": [reason]},
            )
        return await self._claim()

    async def recover_forever(self) -> None:
        while True:
            try:
                await self.recover()
            except (psycopg.Error, OSError) as error:
                log.warning("recovery paused: %s", type(error).__name__)
            await asyncio.sleep(1)

    # ---- what people can do ----

    async def create_task(self, user: str, agent: str, purpose: str, scope: dict, minutes: int) -> dict:
        for name, values in scope.items():
            if name not in SCOPE or not all(type(v) is SCOPE[name] for v in values):
                raise Refused("bad_scope")
        if has_hidden(purpose):
            raise Refused("hidden_characters")
        handle = secrets.token_urlsafe(32)
        async with self.pool.connection() as db:
            if not await one(db, "SELECT 1 FROM agents WHERE name = %s", agent):
                raise Refused("unknown_agent")
            task = await one(
                db,
                "INSERT INTO tasks (handle_hash, agent, purpose, scope, created_by, expires_at)"
                " VALUES (%s, %s, %s, %s, %s, now() + make_interval(mins => %s)) RETURNING id, expires_at",
                digest(handle), agent, purpose, Jsonb(scope), user, minutes,
            )  # fmt: skip
            await audit(db, "task_created", user, task["id"], None, {"agent": agent, "scope": scope})
        # Shown once. The database keeps only its hash.
        return {"task_id": str(task["id"]), "handle": handle, "expires_at": task["expires_at"].isoformat()}

    async def close_task(self, user: str, task_id: UUID) -> None:
        async with self.pool.connection() as db:
            row = await one(
                db,
                "UPDATE tasks SET state = 'closed' WHERE id = %s AND state <> 'closed' RETURNING id",
                task_id,
            )
            if row is None:
                raise Refused("no_such_task")
            await audit(db, "task_closed", user, task_id, None, {})

    async def set_agent(self, user: str, name: str, enabled: bool) -> None:
        async with self.pool.connection() as db:
            if not await one(
                db, "UPDATE agents SET enabled = %s WHERE name = %s RETURNING name", enabled, name
            ):
                raise Refused("unknown_agent")
            await audit(
                db, "agent_enabled" if enabled else "agent_disabled", user, None, None, {"agent": name}
            )

    async def answer(self, user: str, call_id: UUID, approve: bool, args_hash: str) -> Outcome:
        """A person decides about exactly the arguments they saw, identified by their hash."""
        async with self.pool.connection() as db:
            seen = await one(db, "SELECT * FROM calls WHERE id = %s", call_id)
        if seen is None:
            raise Refused("no_such_call")
        tool, args = TOOLS[seen["tool"]], seen["args"]
        facts = await self.company.facts(tool.name, args) if approve else {}
        async with self.pool.connection() as db:
            task = await one(db, "SELECT * FROM tasks WHERE id = %s FOR UPDATE", seen["task_id"])
            call = await one(
                db, "SELECT *, expires_at <= now() AS late FROM calls WHERE id = %s FOR UPDATE", call_id
            )
            check_still_waiting(call)
            check_same_arguments(call, args_hash)
            check_somebody_else(task, user)
            state, kind, reasons = "rejected", "rejected", ["rejected_by_a_person"]
            if approve:
                # Time has passed. The policy looks at today's facts, not at the old ones.
                await self._lock(db, task["id"])
                verdict, reasons = await self._ask(db, task, tool, args, facts, approving=call_id)
                state, kind = ("denied", "denied") if verdict == "deny" else ("running", "approved")
            call = await one(
                db,
                "UPDATE calls SET state = %s, decided_by = %s, decided_at = now(), reasons = %s,"
                " lease_until = now() + make_interval(secs => %s) WHERE id = %s RETURNING *",
                state, user, reasons, self.settings.lease_seconds, call_id,
            )  # fmt: skip
            if state == "rejected":
                await self._count_denial(db, task)
            await audit(db, kind, user, task["id"], call_id, {
                "tool": tool.name, "args_hash": args_hash, "reasons": reasons, "facts": facts,
                "policy": await self.policy.revision() if approve else None,
            })  # fmt: skip
        return await self._run(call) if state == "running" else self._outcome(call)

    async def _note(self, kind: str, actor: str, task, call, body: dict) -> None:
        async with self.pool.connection() as db:
            await audit(db, kind, actor, task, call, body)


def tool_name(name: str) -> str:
    """The name of an unknown tool is free text from the agent, so the log keeps a hash of it."""
    return name if name in TOOLS else f"unknown {fingerprint({'name': name})[:16]}"


def check_still_waiting(call: dict) -> None:
    if call["state"] != "waiting" or call["late"]:
        raise Refused("not_waiting")


def check_same_arguments(call: dict, args_hash: str) -> None:
    if call["args_hash"] != args_hash:
        raise Refused("not_what_you_saw")


def check_somebody_else(task: dict, user: str) -> None:
    if task["created_by"] == user:
        raise Refused("own_task")


async def one(db, query: str, *values) -> dict | None:
    return await (await db.execute(query, values)).fetchone()


async def many(db, query: str, *values) -> list[dict]:
    return await (await db.execute(query, values)).fetchall()


async def audit(db, kind: str, actor: str, task, call, body: dict) -> None:
    """Always the last statement of a transaction, because it holds a global lock."""
    await db.execute("SELECT audit_append(%s, %s, %s, %s, %s)", (kind, actor, task, call, Jsonb(body)))
