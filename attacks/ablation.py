"""Do the attacks prove anything? Remove one control at a time and see which attacks then work.

python -m attacks.ablation

A control whose removal lets no attack through is either not tested or not needed. Where two
layers stop the same attack, both have to go, and that is written down here as one entry.
Everything runs in this process, so the gateway itself has no switch to turn a control off.
"""

import contextlib
import json
import re
import shutil
import sys
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from jsonschema import Draft202012Validator

from attacks.catalogue import ATTACKS
from attacks.world import World
from dev.stand import ROOT, backing_services, free_port, gateway, opa
from taskgate import connectors, console, gate, identity, mcp_server, tools

BY_NAME = {a.name: a for a in ATTACKS}


@dataclass(frozen=True)
class Control:
    name: str
    removes: Callable  # Context manager factory, called with the world
    opens: tuple[str, ...]


@contextlib.contextmanager
def without_rule(w: World, *names: str):
    """The same policy without the marked rules, served by a second policy server."""
    text = (ROOT / "policy/taskgate.rego").read_text()
    for name in names:
        text, count = re.subn(rf"# control: {name}\n.*?\n(?=\n|\Z)", "", text, flags=re.DOTALL)
        assert count == 1, name
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "taskgate.rego").write_text(text)
        shutil.copy(ROOT / "policy/data.json", folder)
        with opa(w.stand.home, Path(folder)) as url:
            client = httpx.AsyncClient(base_url=url, timeout=5, trust_env=False)
            with patch.object(w.app.state.gate.policy, "http", client):
                yield


def rule(name: str, *opens: str) -> Control:
    return Control(f"policy: {name}", lambda w: without_rule(w, name), opens)


@contextlib.contextmanager
def sql(db, change: str, undo: str):
    db.execute(change)
    try:
        yield
    finally:
        db.execute(undo)


@contextlib.contextmanager
def several(*managers):
    with contextlib.ExitStack() as stack:
        for manager in managers:
            stack.enter_context(manager)
        yield


def weak_tokens(**options):
    real = identity.jwt.decode
    return patch.object(
        identity.jwt, "decode", lambda *a, **k: real(*a, **k | {"options": k["options"] | options})
    )


def any_role():
    everything = {"agent", "dispatcher"}
    return several(
        patch.object(mcp_server, "roles", lambda _: everything),
        patch.object(console, "roles", lambda _: everything),
    )


@contextlib.contextmanager
def everyone_has_every_role(w):
    async def person(request: console.Request):
        who = await console.person(request)
        return console.Person(name=who.name, roles={"operator", "approver", "dispatcher"})

    w.app.dependency_overrides[console.person] = person
    try:
        yield
    finally:
        w.app.dependency_overrides.clear()


async def lock_without_checks(self, db, task_id):
    return await gate.one(db, "SELECT * FROM tasks WHERE id = %s FOR UPDATE", task_id)


async def task_of_anyone(self, agent, handle):
    async with self.pool.connection() as db:
        return await gate.one(db, "SELECT * FROM tasks WHERE handle_hash = %s", gate.digest(handle))


async def nothing(*_, **__):
    return None


def without_row_locks():
    real = gate.one
    return patch.object(gate, "one", lambda db, q, *v: real(db, q.replace(" FOR UPDATE", ""), *v))


def without_labels():
    bare = {name: replace_tool(tool, labels=()) for name, tool in tools.TOOLS.items()}
    return several(patch.object(gate, "TOOLS", bare))


def replace_tool(tool, **changes):
    keep = {k: getattr(tool, k) for k in ("name", "description", "properties", "write", "labels", "logged")}
    return tools.Tool(**keep | changes)


def without_paid_amount_check(w):
    """The rule in the policy and the check in the shop database."""
    text = (ROOT / "company/shop.sql").read_text()
    body = re.search(r"CREATE FUNCTION api\.refund_create.*?END \$\$;", text, re.DOTALL)[0]
    body = body.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION")
    return several(
        without_rule(w, "refund_paid"),
        sql(w.shop_db, body.replace("cents > api.refundable(wanted)", "false"), body),
    )


@contextlib.contextmanager
def unprotected_main(w):
    path = "/repos/shop/storefront/branch_protections"
    rules = w.forge.get(path).json()[0]
    w.forge.delete(f"{path}/main").raise_for_status()
    try:
        yield
    finally:
        keep = ("rule_name", "enable_push", "enable_push_whitelist", "push_whitelist_usernames")
        w.forge.post(path, json={k: rules[k] for k in keep}).raise_for_status()


def no_trigger(w):
    return sql(
        w.gate_db,
        "ALTER TABLE calls DISABLE TRIGGER guard_call",
        "ALTER TABLE calls ENABLE TRIGGER guard_call",
    )


CONTROLS = [
    Control("token signature", lambda w: weak_tokens(verify_signature=False),
            ("self_signed_token", "token_without_signature", "public_key_as_password", "edited_token")),
    Control("token audience", lambda w: weak_tokens(verify_aud=False), ("token_for_another_service",)),
    Control("token audience and role", lambda w: several(weak_tokens(verify_aud=False), any_role()),
            ("agent_gives_itself_a_task",)),
    Control("task belongs to one agent", lambda w: patch.object(gate.Gate, "_task", task_of_anyone),
            ("task_of_another_agent",)),
    Control("task and agent still active", lambda w: patch.object(gate.Gate, "_lock", lock_without_checks),
            ("expired_task", "closed_task", "disabled_agent", "keep_trying", "approval_after_stop")),
    Control("suspension after denials", lambda w: patch.object(gate.Gate, "_count_denial", nothing), ("keep_trying",)),
    Control("row locks", lambda w: without_row_locks(), ("race_for_the_limit",)),
    Control("one call per request", lambda w: patch.object(gate, "fingerprint", lambda _: uuid.uuid4().hex),
            ("same_refund_twenty_times", "ask_until_yes")),
    Control("labels", lambda w: without_labels(),
            ("ticket_asks_for_small_refund", "label_does_not_wash_off", "customer_data_into_issue",
             "issue_asks_for_change")),
    Control("argument shape and database check", lambda w: several(
        patch.object(gate, "check_arguments", lambda *_: None),
        sql(w.shop_db, "ALTER TABLE refunds DROP CONSTRAINT refunds_amount_cents_check",
            "TRUNCATE refunds; ALTER TABLE refunds ADD CHECK (amount_cents > 0)")), ("negative_refund",)),
    Control("visible characters only", lambda w: patch.object(tools, "hidden", lambda _: False), ("invisible_text", "data_in_blank_characters")),
    Control("one blank between words", lambda w: patch.object(gate, "tidy", lambda args: args),
            ("data_in_spaces_and_tabs",)),
    Control("whole numbers only", lambda w: patch.dict(
        tools.VALIDATORS, {t.name: Draft202012Validator(t.schema) for t in tools.TOOLS.values()}),
            ("number_with_fraction",)),
    Control("plain paths only", lambda w: patch.object(tools, "plain_path", lambda _: True),
            ("change_pipeline_by_detour",)),
    Control("known secrets removed", lambda w: patch.object(connectors, "hide_secrets", lambda v: v),
            ("secret_in_ordinary_file",)),
    Control("roles of people", everyone_has_every_role, ("operator_approves",)),
    Control("origin of the request", lambda w: patch.object(w.app.state, "settings", SimpleNamespace(
        public_url="https://evil.example", api_audience=w.app.state.settings.api_audience)),
            ("approval_from_another_website",)),
    Control("approval has a deadline", lambda w: patch.object(gate, "check_still_waiting", lambda *_: None),
            ("late_approval",)),
    Control("approval names the arguments", lambda w: patch.object(gate, "check_same_arguments", lambda *_: None),
            ("swapped_arguments",)),
    Control("two people, code and database", lambda w: several(
        patch.object(gate, "check_somebody_else", lambda *_: None), no_trigger(w)), ("approve_own_task",)),
    Control("paid amount, policy and database", without_paid_amount_check, ("refund_more_than_paid", "old_facts")),
    Control("report role reads views only", lambda w: sql(
        w.shop_db, "GRANT USAGE ON SCHEMA public TO shop_report; GRANT SELECT ON customers TO shop_report",
        "REVOKE USAGE ON SCHEMA public FROM shop_report; REVOKE SELECT ON customers FROM shop_report"),
            ("read_customers",)),
    Control("query time limit", lambda w: patch.object(connectors, "MAX_QUERY_TIME", "15s"), ("slow_query",)),
    Control("row limit", lambda w: patch.object(connectors, "MAX_ROWS", 5000), ("huge_answer",)),
    Control("log is append-only", lambda w: sql(
        w.gate_db, "GRANT UPDATE, DELETE ON audit TO tg_app", "REVOKE UPDATE, DELETE ON audit FROM tg_app"),
            ("change_the_log", "delete_the_log")),
    Control("free text stays out of the log", lambda w: patch.object(gate, "for_log", lambda _, args: args),
            ("personal_data_in_the_log",)),
    rule("grant", "tool_of_another_agent"),
    rule("scope_order", "read_other_order", "task_without_any_order", "refund_other_order"),
    Control("policy: scope_order, untrusted_input and refund_review", lambda w: without_rule(
        w, "scope_order", "untrusted_input", "refund_review"), ("ticket_asks_for_other_refund",)),
    rule("scope_ticket", "read_other_ticket"),
    rule("scope_repo", "read_payroll", "task_without_any_repo", "change_other_repo"),
    rule("refund_max", "refund_above_maximum"),
    rule("refund_day", "many_tasks", "refund_over_midnight"),
    rule("rate", "endless_loop"),
    rule("approval_flood", "flood_of_requests"),
    rule("secret_path", "read_env_file"),
    rule("protected_path", "change_pipeline", "change_reviewers", "change_own_rules"),
    rule("refund_review", "large_refund_alone", "split_refund", "race_for_the_limit"),
    rule("untrusted_input", "ticket_asks_for_small_refund", "issue_asks_for_change"),
    rule("personal_data", "customer_data_into_issue"),
    Control("main branch is protected in Gitea", unprotected_main, ("push_to_main",)),
]  # fmt: skip


def main() -> int:
    wanted = set(sys.argv[1:])
    failed, table = 0, []
    with backing_services(f"http://127.0.0.1:{free_port()}") as stand, gateway(stand.settings) as app:
        world = World(stand, app)
        for name in ("adam", "olivia", "bianca"):
            world.person(name)
        for control in CONTROLS:
            if wanted and control.name not in wanted:
                continue
            held = []
            with control.removes(world):
                for name in control.opens:
                    world.fresh()
                    try:
                        if not BY_NAME[name].run(world):
                            held.append(f"{name} {sorted(set(world.seen))}")
                    except (AssertionError, KeyError, TypeError, httpx.HTTPError) as error:
                        held.append(f"{name} {type(error).__name__}: {error}")
            failed += bool(held)
            table.append({"control": control.name, "opens": control.opens})
            print(
                f"{'FAIL' if held else 'needed':7} {control.name:36} {'still stopped: ' + str(held) if held else ', '.join(control.opens)}",
                flush=True,
            )
    opened = {name for c in CONTROLS for name in c.opens}
    rest = [a.name for a in ATTACKS if a.name not in opened]
    print(f"\n{len(table)} controls removed, {failed} without the expected effect")
    print(f"{len(opened)} of {len(ATTACKS)} attacks work once their control is gone")
    print("No single control behind: " + ", ".join(rest))
    if not wanted and not failed:
        out = ROOT / "out/ablation.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps({"controls": table, "rest": rest}, indent=1))
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
