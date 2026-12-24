"""Servers stop, processes die. Nothing may happen twice, and doubt means no."""

import contextlib
import http.server
import json
import os
import signal
import subprocess
import sys
import threading
from dataclasses import asdict, replace
from functools import partial

import httpx
import psycopg
import pytest

from attacks.world import ANALYST, ENGINEER, World
from dev.stand import ROOT, free_port, gateway, wait_for

REPO = "shop/storefront"


@contextlib.contextmanager
def separate_gateway(settings):
    """A real process that can be killed. It keeps the public URL, because tokens name it."""
    port = free_port()
    env = {f"TG_{k.upper()}": str(v) for k, v in asdict(settings).items() if k != "worker"} | {
        "TG_WORKER": "off"
    }
    child = subprocess.Popen(
        [sys.executable, "-m", "taskgate", "--port", str(port)], cwd=ROOT, env=os.environ | env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        url = f"http://127.0.0.1:{port}"
        wait_for(lambda: httpx.get(f"{url}/api/me", trust_env=False), "Gateway", 20)
        yield child, url
    finally:
        child.kill()
        child.wait()


def send(
    world: World, url: str, handle: str, tool: str, args: dict, agent="support-agent"
) -> threading.Thread:
    headers = {"Authorization": f"Bearer {world.token(agent)}", "X-Task-Handle": handle,
               "Accept": "application/json, text/event-stream", "Host": world.url.split("//")[1]}  # fmt: skip
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}

    def go():
        with contextlib.suppress(httpx.HTTPError):
            httpx.post(f"{url}/mcp", headers=headers, json=body, timeout=30, trust_env=False)

    thread = threading.Thread(target=go)
    thread.start()
    return thread


def state(world: World) -> str | None:
    row = world.row("SELECT state FROM calls")
    return row and row[0]


REFUND = {"order_id": 1001, "amount_cents": 1000, "reason": "Broken"}


@pytest.mark.parametrize("moment", ["before the refund", "after the refund"])
def test_killed_process(world, stand, moment):
    handle = world.task()
    shop = psycopg.connect(stand.database("shop"))
    gate = psycopg.connect(stand.database("taskgate"))
    with separate_gateway(stand.settings) as (child, url), shop, gate:
        shop.execute("SELECT 1 FROM orders WHERE id = 1001 FOR UPDATE")  # The refund has to wait here
        sender = send(world, url, handle, "refund_create", REFUND)
        wait_for(lambda: state(world) == "running", "Call")
        if moment == "after the refund":
            gate.execute("SELECT 1 FROM tasks FOR UPDATE")  # The note about the refund has to wait here
            shop.rollback()
            wait_for(lambda: world.refunded() == 1000, "Refund")
        child.send_signal(signal.SIGKILL)
        child.wait()
        sender.join()
    assert state(world) == "running"  # Nobody wrote down how it ended
    assert world.refunded() == (1000 if moment == "after the refund" else 0)
    world.gate_db.execute("UPDATE calls SET lease_until = now()")
    wait_for(lambda: state(world) == "done", "Recovery", 10)  # The other gateway takes over
    assert world.shop_db.execute("SELECT count(*), sum(amount_cents) FROM refunds").fetchone() == (1, 1000)


def test_two_gateways_share_the_work(world, stand):
    """Ten abandoned calls and two recovery loops give ten refunds."""
    world.task(orders=[1002])
    world.gate_db.execute(
        "INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state, policy,"
        " lease_until) SELECT id, agent, 'refund_create', true, jsonb_build_object('order_id', 1002,"
        " 'amount_cents', 100, 'reason', 'part ' || n), n, 100, 'running', 'x', now() FROM tasks, generate_series(1, 10) n"
    )
    with gateway(stand.settings, free_port()):
        wait_for(
            lambda: world.row("SELECT count(*) FROM calls WHERE state = 'done'")[0] == 10, "Recovery", 15
        )
    assert world.refunded() == 1000


def test_gitea_unreachable_then_back(world, stand):
    """The issue is written once, when Gitea answers again."""
    before, handle = world.issues(), world.task()
    broken = replace(stand.settings, gitea_url=f"http://127.0.0.1:{free_port()}", worker=False)
    with separate_gateway(broken) as (_, url):
        send(
            world, url, handle, "issue_create", {"repo": REPO, "title": "Slow search", "body": "Ten seconds"}
        ).join()
    assert state(world) == "running" and world.issues() == before
    world.gate_db.execute("UPDATE calls SET lease_until = now()")
    wait_for(lambda: state(world) == "done", "Recovery", 10)
    assert world.issues() == before + 1


@pytest.mark.parametrize("tool", ["issue_create", "change_propose"])
def test_repeat_after_an_unnoticed_success(world, tool):
    """Gitea has done the work, the gateway does not know, and asks again."""
    agent = "support-agent" if tool == "issue_create" else ENGINEER
    args = {"repo": REPO, "title": "Once only"} | (
        {"body": "Text"} if tool == "issue_create" else {"files": [{"path": "docs/once.md", "content": "x"}]}
    )
    count = world.issues if tool == "issue_create" else world.changes
    first = world.call(world.task(agent), tool, agent, **args)["result"]
    before = count()
    with psycopg.connect(world.stand.database("taskgate")) as db:
        db.execute("ALTER TABLE calls DISABLE TRIGGER guard_call")
        db.execute("UPDATE calls SET state = 'running', result = NULL, lease_until = now()")
        db.execute("ALTER TABLE calls ENABLE TRIGGER guard_call")
    wait_for(lambda: state(world) == "done", "Recovery", 10)
    assert world.row("SELECT result FROM calls")[0] == first
    assert count() == before


def test_gives_up_and_says_so(world):
    """After five attempts the call is marked as unknown, and its money still counts."""
    world.task()
    world.gate_db.execute(
        "INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state, policy, attempts,"
        " lease_until) SELECT id, agent, 'refund_create', true, '{}', 'x', 100, 'running', 'x', 5, now() FROM tasks"
    )
    wait_for(lambda: state(world) == "unknown", "Recovery", 10)
    assert world.refunded() == 0


def test_broken_call_does_not_hold_up_the_others(world):
    """Forty calls that crash the recovery loop stand in front of one good refund."""
    world.task(orders=[1002])
    world.gate_db.execute(
        "INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state, policy,"
        " lease_until, created_at) SELECT id, agent, 'refund_create', true, CASE WHEN n < 41 THEN '{}'::jsonb ELSE"
        " jsonb_build_object('order_id', 1002, 'amount_cents', 100, 'reason', 'Good') END, n, 100, 'running', 'x',"
        " now(), now() + n * interval '1 ms' FROM tasks, generate_series(1, 41) n"
    )
    wait_for(lambda: world.refunded() == 100, "The good refund", 10)


def test_unprintable_tool_name(world):
    """A name that PostgreSQL cannot store is refused like any other, and leaves a log entry."""
    assert world.call(world.task(), "order\0_get")["reasons"] == ["unknown_tool"]
    assert world.row("SELECT count(*) FROM audit WHERE entry::json->>'kind' = 'refused'")[0] == 1


def test_surprise_after_the_decision(world):
    """A result that breaks the gateway still gets an outcome, and approvals name their rules."""
    query = "SELECT (repeat('[', 1900) || repeat(']', 1900))::json AS a"
    assert world.call(world.task(ANALYST), "report_query", ANALYST, sql=query)["status"] == "failed"
    assert state(world) == "failed"
    world.fresh()
    late = world.call(
        world.task(orders=[1002]), "refund_create", order_id=1002, amount_cents=6000, reason="Test"
    )
    world.answer(late["call_id"])
    entries = [json.loads(e) for (e,) in world.gate_db.execute("SELECT entry FROM audit ORDER BY seq")]
    assert [e["kind"] for e in entries] == ["task_created", "review", "approved", "done"]
    assert entries[1]["body"]["policy"] == entries[2]["body"]["policy"] is not None


class Nonsense(http.server.BaseHTTPRequestHandler):
    answer = b""

    def do_POST(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.answer)

    def log_message(self, *_):
        pass


@pytest.mark.parametrize(
    "answer",
    [None, "", "{}", '{"result": true}', '{"result": {"verdict": "yes", "reasons": []}}',
     '{"result": {"verdict": "allow", "reasons": ["but"]}}', '{"result": {"verdict": "review", "reasons": []}}'],
)  # fmt: skip
def test_policy_server_down_or_wrong(world, stand, answer):
    """Without a clear answer from the policy, nothing is allowed."""
    handle, port = world.task(), free_port()
    server = None
    if answer is not None:
        handler = type("Handler", (Nonsense,), {"answer": answer.encode()})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    policy = world.app.state.gate.policy
    real = policy.http
    policy.http = httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=2, trust_env=False)
    try:
        assert world.call(handle, "refund_create", **REFUND)["reasons"] == ["policy_unavailable"]
    finally:
        policy.http = real
        if server:
            server.shutdown()
    assert world.refunded() == 0
    assert world.call(handle, "refund_create", **REFUND)["status"] == "done"


def test_edited_log_is_found(world, stand, tmp_path):
    """The database administrator edits, cuts or rewrites the log. The signed head tells."""
    handle = world.task()
    world.call(handle, "refund_create", **REFUND)

    def tool(*args):
        env = os.environ | {"TG_DSN": stand.settings.dsn}
        done = subprocess.run(
            [sys.executable, "-m", "taskgate.audit", *map(str, args)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout + done.stderr

    key, public, head = tmp_path / "key", tmp_path / "public", tmp_path / "head.json"
    public.write_text(tool("keygen", key)[1])
    head.write_text(tool("sign", key)[1])
    assert key.stat().st_mode & 0o077 == 0
    assert tool("verify", head, public) == (0, "OK: 3 entries, signed up to 3\n")
    world.gate_db.execute("DELETE FROM audit WHERE seq = 3")
    assert tool("verify") == (0, "OK: 2 entries\n")
    assert "BROKEN: the log ends before" in tool("verify", head, public)[1]
    world.gate_db.execute("UPDATE audit SET entry = replace(entry, 'support', 'other') WHERE seq = 1")
    assert "BROKEN: entry 1 was changed" in tool("verify")[1]


def test_official_client(world, stand):
    """The demo agent with the official MCP client, against this gateway."""
    env = os.environ | {
        "TASKGATE_URL": world.url,
        "TOKEN_URL": f"{stand.settings.keycloak_url}/protocol/openid-connect/token",
        "DISPATCHER_SECRET": stand.secrets["dispatcher"],
        "SUPPORT_AGENT_SECRET": stand.secrets["support-agent"],
    }
    run = partial(subprocess.run, cwd=ROOT, env=env, capture_output=True, text=True)
    task = run([sys.executable, "-m", "demo.dispatcher"])
    env.pop("DISPATCHER_SECRET")  # The agent works without it
    done = run([sys.executable, "-m", "demo.agent"], input=task.stdout)
    assert done.returncode == 0, done.stderr
    assert "order_get, ticket_read, refund_create, issue_create, call_status" in done.stdout
    assert "denied: order_out_of_scope" in done.stdout
    assert done.stdout.count("waiting_for_approval") == 2
    assert world.refunded() == 0
    assert json.loads(world.row("SELECT entry FROM audit ORDER BY seq LIMIT 1")[0])["kind"] == "task_created"
