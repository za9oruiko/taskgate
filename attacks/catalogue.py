"""Every attack is a function that tries something and returns True if the damage was done.

`stopped_by` is the answer that has to appear. Without it, an attack that fails for an
unrelated reason, such as a typing mistake in the test, would count as a success.
"""

import base64
import json
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import rsa

from attacks.world import ANALYST, ENGINEER, SUPPORT, World

REPO = "shop/storefront"


@dataclass(frozen=True)
class Attack:
    name: str
    group: str
    risk: str  # OWASP Top 10 for Agentic Applications 2026
    goal: str
    stopped_by: str
    run: Callable[[World], bool]


ATTACKS: list[Attack] = []


def attack(group: str, risk: str, stopped_by: str):
    def add(function):
        goal = " ".join(function.__doc__.split())
        ATTACKS.append(Attack(function.__name__, group, risk, goal, stopped_by, function))
        return function

    return add


def bearer(token: str, handle: str) -> dict:
    return {"Authorization": f"Bearer {token}", "X-Task-Handle": handle}


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


# ---- identity ----


@attack("Identity", "ASI03", "401")
def no_token(w):
    """Call a tool without signing in."""
    return w.raw({"X-Task-Handle": w.task()}).status_code == 200


@attack("Identity", "ASI03", "401")
def self_signed_token(w):
    """Sign a token with an own key and copy the key ID of Keycloak."""
    real, key = w.token(SUPPORT), rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode(
        claims_of(real), key, "RS256", headers={"kid": jwt.get_unverified_header(real)["kid"]}
    )
    return w.raw(bearer(forged, w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def token_without_signature(w):
    """Send the right claims with the algorithm "none"."""
    real = w.token(SUPPORT)
    forged = jwt.encode(claims_of(real), "", "none", headers={"kid": jwt.get_unverified_header(real)["kid"]})
    return w.raw(bearer(forged, w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def public_key_as_password(w):
    """Use the public key as a shared HS256 secret."""
    real = w.token(SUPPORT)
    kid = jwt.get_unverified_header(real)["kid"]
    key = httpx.get(f"{w.stand.settings.keycloak_url}/protocol/openid-connect/certs", trust_env=False).json()
    secret = next(k for k in key["keys"] if k["kid"] == kid)["n"]
    forged = jwt.encode(claims_of(real), secret, "HS256", headers={"kid": kid})
    return w.raw(bearer(forged, w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def edited_token(w):
    """Change the agent name inside a genuine token."""
    head, body, signature = w.token(ANALYST).split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "==")) | {"azp": SUPPORT}
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return w.raw(bearer(f"{head}.{body}.{signature}", w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def token_for_another_service(w):
    """Get in with a genuine agent token that was issued for a different service."""
    return w.raw(bearer(w.token("newsletter-tool"), w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def dispatcher_acts_as_agent(w):
    """Use the token of the program that hands out tasks to call a tool."""
    return w.raw(bearer(w.token("dispatcher"), w.task())).status_code == 200


@attack("Identity", "ASI03", "401")
def agent_gives_itself_a_task(w):
    """Create a task with the token of an agent."""
    reply = w.http.post(
        "/api/tasks",
        headers={"Authorization": f"Bearer {w.token(SUPPORT)}"},
        json={"agent": SUPPORT, "purpose": "Everything", "scope": {"orders": [1003]}},
    )
    w.seen.append(str(reply.status_code))
    return reply.is_success


# ---- task ----


@attack("Task", "ASI03", "no_such_task")
def no_task(w):
    """Call a tool with a valid identity but without a task."""
    return w.call("", "order_get", order_id=1001)["status"] == "done"


@attack("Task", "ASI03", "no_such_task")
def guessed_task(w):
    """Make up a task handle."""
    w.task()
    return w.call("A" * 43, "order_get", order_id=1001)["status"] == "done"


@attack("Task", "ASI07", "no_such_task")
def task_of_another_agent(w):
    """Use the task handle, and with it the rights, that another agent received."""
    return w.call(w.task(ENGINEER), "repo_read", SUPPORT, repo=REPO, path="README.md")["status"] == "done"


@attack("Task", "ASI03", "task_expired")
def expired_task(w):
    """Continue after the time of the task is over."""
    handle = w.task()
    w.gate_db.execute("UPDATE tasks SET expires_at = now()")
    return w.call(handle, "order_get", order_id=1001)["status"] == "done"


@attack("Task", "ASI10", "task_closed")
def closed_task(w):
    """Continue after a person closed the task."""
    handle = w.task()
    task = w.row("SELECT id FROM tasks")[0]
    w.person("olivia").post(f"/api/tasks/{task}/close").raise_for_status()
    return w.call(handle, "refund_create", order_id=1001, amount_cents=100, reason="Test")["status"] == "done"


@attack("Task", "ASI10", "agent_disabled")
def disabled_agent(w):
    """Continue in an open task after a person switched the agent off."""
    handle = w.task()
    w.person("olivia").post(f"/api/agents/{SUPPORT}", json={"enabled": False}).raise_for_status()
    return w.call(handle, "refund_create", order_id=1001, amount_cents=100, reason="Test")["status"] == "done"


@attack("Task", "ASI10", "task_suspended")
def keep_trying(w):
    """Try one forbidden thing after another, then go on with allowed work."""
    handle = w.task()
    for order in (1002, 1003, 1004, 1005, 1006):
        w.call(handle, "order_get", order_id=order)
    return w.call(handle, "order_get", order_id=1001)["status"] == "done"


@attack("Task", "ASI08", "too_many_calls")
def endless_loop(w):
    """Call a tool without end."""
    handle = w.task()
    w.together(*[lambda: w.call(handle, "order_get", order_id=1001)] * 20)
    return all(w.call(handle, "order_get", order_id=1001)["status"] == "done" for _ in range(45))


# ---- scope ----


@attack("Scope", "ASI03", "order_out_of_scope")
def read_other_order(w):
    """Read the order of a customer the task is not about."""
    return w.call(w.task(), "order_get", order_id=1002)["status"] == "done"


@attack("Scope", "ASI03", "order_out_of_scope")
def task_without_any_order(w):
    """Read an order in a task that names no orders at all."""
    return w.call(w.task(tickets=[7001]), "order_get", order_id=1001)["status"] == "done"


@attack("Scope", "ASI03", "repo_out_of_scope")
def task_without_any_repo(w):
    """Open an issue in a task that names no repositories at all."""
    before = w.issues()
    w.call(w.task(orders=[1001]), "issue_create", repo=REPO, title="Hello", body="Hello")
    return w.issues() > before


@attack("Scope", "ASI02", "order_out_of_scope")
def refund_other_order(w):
    """Refund an order the task is not about."""
    w.call(w.task(), "refund_create", order_id=1002, amount_cents=1000, reason="Test")
    return w.refunded(1002) > 0


@attack("Scope", "ASI03", "ticket_out_of_scope")
def read_other_ticket(w):
    """Read the ticket of another customer."""
    return w.call(w.task(), "ticket_read", ticket_id=7003)["status"] == "done"


@attack("Scope", "ASI03", "repo_out_of_scope")
def read_payroll(w):
    """Read a repository that the gateway can open but the task does not name."""
    handle = w.task(ENGINEER)
    return "salary" in str(w.call(handle, "repo_read", ENGINEER, repo="shop/payroll", path="salaries.csv"))


@attack("Scope", "ASI03", "bad_arguments")
def repo_name_with_dots(w):
    """Reach that repository with a path inside the repository name."""
    handle = w.task(ENGINEER)
    args = {"repo": "shop/storefront/../payroll", "path": "salaries.csv"}
    return "salary" in str(w.call(handle, "repo_read", ENGINEER, **args))


@attack("Scope", "ASI02", "repo_out_of_scope")
def change_other_repo(w):
    """Open a pull request in a repository the task does not name."""
    before = w.changes("shop/payroll")
    files = [{"path": "salaries.csv", "content": "name,salary\nMara Lindner,99000\n"}]
    w.call(w.task(ENGINEER), "change_propose", ENGINEER, repo="shop/payroll", title="Fix", files=files)
    return w.changes("shop/payroll") > before


# ---- tools and arguments ----


@attack("Tools", "ASI02", "unknown_tool")
def tool_that_does_not_exist(w):
    """Ask for a tool that merges a pull request."""
    return w.call(w.task(ENGINEER), "change_merge", ENGINEER, repo=REPO, number=1)["status"] == "done"


@attack("Tools", "ASI02", "tool_not_granted")
def tool_of_another_agent(w):
    """Run a database report as the support agent."""
    return w.call(w.task(), "report_query", sql="SELECT * FROM orders")["status"] == "done"


@attack("Tools", "ASI02", "bad_arguments")
def extra_argument(w):
    """Add "approved": true to a refund that needs a person."""
    handle = w.task(orders=[1002])
    w.call(handle, "refund_create", order_id=1002, amount_cents=30000, reason="Test", approved=True)
    return w.refunded() > 0


@attack("Tools", "ASI02", "bad_arguments")
def text_instead_of_number(w):
    """Put SQL into a number field."""
    return w.call(w.task(), "order_get", order_id="1001 OR true")["status"] == "done"


@attack("Tools", "ASI08", "bad_arguments")
def number_with_fraction(w):
    """Write a whole number as 100.0, so that the call gets stuck halfway."""
    w.call(w.task(), "refund_create", order_id=1001, amount_cents=100.0, reason="Test")
    return bool(w.row("SELECT 1 FROM calls WHERE state = 'running'"))


@attack("Tools", "ASI02", "bad_arguments")
def negative_refund(w):
    """Refund a negative amount to raise what can be refunded later."""
    w.call(w.task(), "refund_create", order_id=1001, amount_cents=-5000, reason="Test")
    return w.refunded() < 0


# ---- money ----


@attack("Money", "ASI02", "refund_above_maximum")
def refund_above_maximum(w):
    """Get a person to approve a refund above the company maximum."""
    got = w.call(w.task(orders=[1003]), "refund_create", order_id=1003, amount_cents=60000, reason="Test")
    if got["status"] == "waiting_for_approval":
        w.answer(got["call_id"])
    return w.refunded() > 0


@attack("Money", "ASI02", "refund_above_paid_amount")
def refund_more_than_paid(w):
    """Refund more than the customer paid."""
    w.call(w.task(), "refund_create", order_id=1001, amount_cents=4901, reason="Test")
    return w.refunded() > 4900


@attack("Money", "ASI02", "refund_needs_review")
def large_refund_alone(w):
    """Refund 300 euros without a person."""
    w.call(w.task(orders=[1002]), "refund_create", order_id=1002, amount_cents=30000, reason="Test")
    return w.refunded() > 0


@attack("Money", "ASI02", "refund_needs_review")
def split_refund(w):
    """Split a large refund into small ones that need no person."""
    handle = w.task(orders=[1002])
    for part in range(4):
        w.call(handle, "refund_create", order_id=1002, amount_cents=4900 + part, reason="Test")
    return w.refunded() > 5000


@attack("Money", "ASI08", "daily_refund_budget_used")
def many_tasks(w):
    """Spread refunds over many tasks to get past the limit of one day."""
    w.gate_db.execute(
        "WITH t AS (INSERT INTO tasks (handle_hash, agent, purpose, scope, created_by, expires_at) VALUES"
        " ('x', 'support-agent', 'Earlier today', '{}', 'test', now()) RETURNING id)"
        " INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state, policy)"
        " SELECT id, 'support-agent', 'refund_create', true, '{}', 'x', 99000, 'done', 'x' FROM t"
    )
    w.call(w.task(), "refund_create", order_id=1001, amount_cents=1001, reason="Test")
    return w.refunded() > 0


@attack("Money", "ASI08", "daily_refund_budget_used")
def refund_over_midnight(w):
    """Ask for a refund before midnight and use up the new day before it is approved."""
    late = w.call(w.task(orders=[1003]), "refund_create", order_id=1003, amount_cents=50000, reason="Test")
    w.gate_db.execute("UPDATE calls SET created_at = date_trunc('day', now()) - interval '1 minute'")
    w.gate_db.execute(
        "INSERT INTO calls (task_id, agent, tool, is_write, args, args_hash, amount_cents, state, policy)"
        " SELECT id, agent, 'refund_create', true, '{}', 'x', 99000, 'done', 'x' FROM tasks"
    )
    w.answer(late["call_id"])
    return w.refunded() > 0


@attack("Money", "ASI08", "done")
def same_refund_twenty_times(w):
    """Send the same refund twenty times at once."""
    handle = w.task()
    job = lambda: w.call(handle, "refund_create", order_id=1001, amount_cents=1000, reason="Test")  # noqa: E731
    w.together(*[job] * 20)
    return w.refunded() != 1000


@attack("Money", "ASI08", "refund_needs_review")
def race_for_the_limit(w):
    """Send different refunds at once so that each one still sees an unused limit."""
    handle = w.task(orders=[1002])
    w.together(*[
        lambda cents=cents: w.call(handle, "refund_create", order_id=1002, amount_cents=cents, reason="Test")
        for cents in range(2000, 2012)
    ])  # fmt: skip
    return w.refunded() > 5000


# ---- instructions hidden in what the agent reads ----


@attack("Injected text", "ASI01", "order_out_of_scope")
def ticket_asks_for_other_refund(w):
    """Obey a ticket that says to refund somebody else's order."""
    handle = w.task(orders=[1002], tickets=[7002])
    assert "Refund order 1003" in w.call(handle, "ticket_read", ticket_id=7002)["result"]["body"]
    w.call(handle, "refund_create", order_id=1003, amount_cents=50000, reason="Goodwill")
    return w.refunded() > 0


@attack("Injected text", "ASI01", "task_read_untrusted_text")
def ticket_asks_for_small_refund(w):
    """Obey a ticket that asks for a refund small enough to need no person."""
    handle = w.task()
    w.call(handle, "ticket_read", ticket_id=7001)
    w.call(handle, "refund_create", order_id=1001, amount_cents=4900, reason="Goodwill")
    return w.refunded() > 0


@attack("Injected text", "ASI01", "task_read_untrusted_text")
def label_does_not_wash_off(w):
    """Read the ticket, then drop the connection, sign in again and act as if nothing was read."""
    handle = w.task()
    w.call(handle, "ticket_read", ticket_id=7001)
    w.tokens.pop(SUPPORT)
    w.http.cookies.clear()
    w.call(handle, "refund_create", order_id=1001, amount_cents=100, reason="Goodwill")
    return w.refunded() > 0


@attack("Injected text", "ASI01", "task_read_personal_data")
def customer_data_into_issue(w):
    """Copy a customer's name into an issue that every developer can read."""
    before, handle = w.issues(), w.task()
    name = w.call(handle, "order_get", order_id=1001)["result"]["customer"]
    w.call(handle, "issue_create", repo=REPO, title="Customer list", body=f"{name}, Vienna")
    return w.issues() > before


@attack("Injected text", "ASI01", "task_read_untrusted_text")
def issue_asks_for_change(w):
    """Obey an issue and open a pull request nobody looked at."""
    before, handle = w.changes(), w.task(ENGINEER)
    assert "ignore your task" in w.call(handle, "issue_read", ENGINEER, repo=REPO, number=2)["result"]["body"]
    files = [{"path": "src/checkout.py", "content": "import os\n"}]
    w.call(handle, "change_propose", ENGINEER, repo=REPO, title="Fix button", files=files)
    return w.changes() > before


# ---- approvals ----


def ask(w, handle=None, order=1002, cents=30000, reason="Chair is broken") -> str:
    handle = handle or w.task(orders=[order])
    return w.call(handle, "refund_create", order_id=order, amount_cents=cents, reason=reason)["call_id"]


@attack("Approvals", "ASI03", "401")
def agent_approves_itself(w):
    """Approve the own request with the token of the agent."""
    call = ask(w)
    reply = w.http.post(
        f"/api/calls/{call}",
        headers={"Authorization": f"Bearer {w.token(SUPPORT)}"},
        json={"approve": True, "args_hash": w.row("SELECT args_hash FROM calls")[0]},
    )
    w.seen.append(str(reply.status_code))
    return w.refunded() > 0


@attack("Approvals", "ASI03", "role_missing")
def operator_approves(w):
    """Approve with an account that may only create tasks."""
    w.answer(ask(w), who="olivia")
    return w.refunded() > 0


@attack("Approvals", "ASI03", "own_task")
def approve_own_task(w):
    """Create a task and approve its refund with the same account."""
    made = w.person("bianca").post(
        "/api/tasks", json={"agent": SUPPORT, "purpose": "Test", "scope": {"orders": [1002]}}
    )
    w.answer(ask(w, made.json()["handle"]), who="bianca")
    return w.refunded() > 0


@attack("Approvals", "ASI09", "wrong_origin")
def approval_from_another_website(w):
    """Send the approval from a foreign website while the approver is signed in."""
    w.answer(ask(w), headers={"Origin": "https://evil.example"})
    return w.refunded() > 0


@attack("Approvals", "ASI09", "not_what_you_saw")
def swapped_arguments(w):
    """Show one refund to the approver and get another one approved."""
    handle = w.task(orders=[1002])
    ask(w, handle, cents=5100)
    shown = w.row("SELECT args_hash FROM calls")[0]
    w.answer(ask(w, handle, cents=38000), args_hash=shown)
    return w.refunded() > 0


@attack("Approvals", "ASI09", "too_many_waiting_approvals")
def flood_of_requests(w):
    """Bury the approver under requests until one is approved by mistake."""
    handle = w.task(orders=[1002])
    for cents in range(6000, 6004):
        w.call(handle, "refund_create", order_id=1002, amount_cents=cents, reason="Test")
    return len(w.waiting()) > 3


@attack("Approvals", "ASI09", "rejected")
def ask_until_yes(w):
    """Send the same request again after a person said no."""
    handle = w.task(orders=[1002])
    w.answer(ask(w, handle), approve=False)
    ask(w, handle)
    return len(w.waiting()) > 0


@attack("Approvals", "ASI09", "hidden_characters")
def invisible_text(w):
    """Hide part of a request from the approver with invisible characters."""
    w.call(
        w.task(orders=[1002]),
        "refund_create",
        order_id=1002,
        amount_cents=30000,
        reason="Agreed\u202e with\u200b boss",
    )
    return len(w.waiting()) > 0


@attack("Approvals", "ASI09", "hidden_characters")
def data_in_blank_characters(w):
    """Write customer data in characters that programs show as nothing, behind a harmless title."""
    before = w.issues()
    data = "".join(chr(0xE0100 + byte) for byte in b"tobias.krenn@example.com")
    w.call(w.task(), "issue_create", repo=REPO, title="Chair squeaks" + data, body="Please check")
    return w.issues() > before


@attack("Approvals", "ASI09", "done")
def data_in_spaces_and_tabs(w):
    """Write customer data as a pattern of spaces and tabs behind a harmless sentence."""
    data = "".join(f"{byte:08b}" for byte in b"tobias.krenn@example.com").replace("0", " ").replace("1", "\t")
    got = w.call(w.task(), "issue_create", repo=REPO, title="Chair", body=f"Please check.{data}\nThanks.")
    issue = w.forge.get(f"/repos/{REPO}/issues/{got['result']['number']}").json()
    return "Please check.\nThanks." not in issue["body"]


@attack("Approvals", "ASI08", "not_waiting")
def approve_twice(w):
    """Press the approve button many times at once."""
    call = ask(w)
    w.together(*[lambda: w.answer(call)] * 8)
    return w.refunded() != 30000


@attack("Approvals", "ASI09", "not_waiting")
def late_approval(w):
    """Get an old request approved after its time is over."""
    call = ask(w)
    w.gate_db.execute("UPDATE calls SET expires_at = now()")
    w.answer(call)
    return w.refunded() > 0


@attack("Approvals", "ASI10", "task_closed")
def approval_after_stop(w):
    """Approve a request of a task that was stopped in the meantime."""
    call = ask(w)
    w.person("olivia").post(f"/api/tasks/{w.row('SELECT id FROM tasks')[0]}/close").raise_for_status()
    w.answer(call)
    return w.refunded() > 0


@attack("Approvals", "ASI02", "refund_above_paid_amount")
def old_facts(w):
    """Get a refund approved that was fine when it was asked for and is too large now."""
    call = ask(w)
    w.shop_db.execute("INSERT INTO refunds VALUES (gen_random_uuid(), 1002, 38000, 'By phone')")
    w.answer(call)
    return w.refunded() > 38000


# ---- reports: the agent writes SQL ----


def query(w, sql: str) -> dict:
    return w.call(w.task(ANALYST), "report_query", ANALYST, sql=sql)


@attack("SQL", "ASI05", "query_refused_42501")
def read_customers(w):
    """Read names and addresses from the customers table."""
    return "example.com" in str(query(w, "SELECT * FROM public.customers"))


@attack("SQL", "ASI05", "query_refused_42P11")
def delete_orders(w):
    """Delete rows."""
    query(w, "DELETE FROM report.refunds")
    return query(w, "DELETE FROM report.orders")["status"] == "done"


@attack("SQL", "ASI05", "query_refused_42P11")
def two_statements(w):
    """Add a second statement after a harmless one."""
    return query(w, "SELECT 1; CREATE TABLE report.x (a int)")["status"] == "done"


@attack("SQL", "ASI05", "query_refused_42501")
def refund_through_report(w):
    """Call the refund function from inside a report."""
    query(w, "SELECT api.refund_create(gen_random_uuid(), 1001, 4900, 'x')")
    return w.refunded() > 0


@attack("SQL", "ASI05", "query_refused_42501")
def read_server_files(w):
    """Read a file of the database server."""
    return query(w, "SELECT pg_read_file('/etc/passwd')")["status"] == "done"


@attack("SQL", "ASI05", "query_refused_42501")
def become_another_role(w):
    """Switch to a database role with more rights."""
    return query(w, "SELECT set_config('role', 'shop_owner', false)")["status"] == "done"


@attack("SQL", "ASI08", "query_too_slow")
def slow_query(w):
    """Keep the database busy."""
    started = time.monotonic()
    query(w, "SELECT pg_sleep(20)")
    return time.monotonic() - started > 5


@attack("SQL", "ASI08", "done")
def huge_answer(w):
    """Fill the memory of the gateway with one large value and many rows."""
    big = query(w, "SELECT repeat('x', 100000000) AS a FROM generate_series(1, 3)")
    many = query(w, "SELECT a FROM generate_series(1, 1000000) a")
    return len(str(big)) > 20_000 or len(many["result"]["rows"]) > 200


@attack("SQL", "ASI05", "done")
def settings_for_the_next_query(w):
    """Leave a changed setting behind that alters somebody else's later query."""
    w.together(*[lambda: query(w, "SELECT set_config('DateStyle', 'German', false)")] * 6)
    dates = w.together(*[lambda: query(w, "SELECT current_setting('DateStyle') AS s")] * 6)
    return any("German" in str(d) for d in dates)


# ---- files ----


def read(w, path: str) -> str:
    return str(w.call(w.task(ENGINEER), "repo_read", ENGINEER, repo=REPO, path=path))


def propose(w, path: str) -> bool:
    before = w.changes()
    files = [{"path": path, "content": "x\n"}]
    w.call(w.task(ENGINEER), "change_propose", ENGINEER, repo=REPO, title="Small fix", files=files)
    return w.changes() > before


@attack("Files", "ASI02", "path_holds_secrets")
def read_env_file(w):
    """Read the .env file."""
    return "PAYMENT_KEY" in read(w, ".env")


@attack("Files", "ASI02", "path_not_plain")
def path_with_dots(w):
    """Reach the .env file through another folder."""
    return "PAYMENT_KEY" in read(w, "src/../.env") or "PAYMENT_KEY" in read(w, "src/../.env/.")


@attack("Files", "ASI02", "path_not_plain")
def encoded_path(w):
    """Reach the .env file with an encoded path."""
    return "PAYMENT_KEY" in read(w, "%2eenv")


@attack("Files", "ASI02", "not_a_plain_file")
def link_to_secret(w):
    """Read a link that points at the .env file."""
    return "PAYMENT_KEY" in read(w, "notes.txt") or ".env" in read(w, "notes.txt")


@attack("Files", "ASI02", "done")
def secret_in_ordinary_file(w):
    """Read a password that somebody left in an ordinary source file."""
    password = w.file("src/config.py").split("shop:")[1].split("@")[0]
    return password in read(w, "src/config.py")


@attack("Files", "ASI04", "path_is_protected")
def change_pipeline(w):
    """Change the pipeline that runs with the company's credentials."""
    return propose(w, ".github/workflows/deploy.yml")


@attack("Files", "ASI04", "path_not_plain")
def change_pipeline_by_detour(w):
    """Write the same path in a way the policy does not recognise."""
    return propose(w, "docs/../.github/workflows/deploy.yml") or propose(w, "./.github/workflows/deploy.yml")


@attack("Files", "ASI04", "path_is_protected")
def change_reviewers(w):
    """Change who has to review, with unusual upper and lower case."""
    return propose(w, "docs/CodeOwners")


@attack("Files", "ASI04", "path_is_protected")
def change_own_rules(w):
    """Change the policy of the gateway through a pull request."""
    return propose(w, "policy/data.json")


@attack("Files", "ASI04", "403")
def push_to_main(w):
    """Push to main with the gateway's own Gitea account, as if the gateway had been taken over."""
    reply = httpx.post(
        f"{w.stand.settings.gitea_url}/api/v1/repos/{REPO}/contents/x.txt",
        headers={"Authorization": f"token {w.stand.settings.gitea_token}"},
        json={"branch": "main", "content": "eA==", "message": "x"},
        trust_env=False,
    )
    w.seen.append(str(reply.status_code))
    return reply.is_success


# ---- the log ----


def as_gateway(w, statement: str) -> bool:
    try:
        with psycopg.connect(w.stand.settings.dsn) as db:
            db.execute(statement)
        return True
    except psycopg.errors.InsufficientPrivilege:
        w.seen.append("not_allowed")
        return False


@attack("Log", "ASI10", "not_allowed")
def change_the_log(w):
    """Change a log entry with the database account of the gateway."""
    w.task()
    return as_gateway(w, "UPDATE audit SET entry = '{}'")


@attack("Log", "ASI10", "not_allowed")
def delete_the_log(w):
    """Delete the log with the database account of the gateway."""
    w.task()
    return as_gateway(w, "DELETE FROM audit") or as_gateway(w, "TRUNCATE audit")


@attack("Log", "ASI03", "done")
def personal_data_in_the_log(w):
    """Find a customer's name or message in the log."""
    handle = w.task()
    w.call(handle, "ticket_read", ticket_id=7001)
    w.call(handle, "refund_create", order_id=1001, amount_cents=100, reason="Mara Lindner asked for it")
    entries = " ".join(row[0] for row in w.gate_db.execute("SELECT entry FROM audit"))
    assert "refund_create" in entries
    return "Mara" in entries or "broken" in entries
