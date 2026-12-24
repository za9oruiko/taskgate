"""Rules that read a missing value are silently undefined in Rego. These tests take every
value away, one at a time, and check that this never turns a "no" into a "yes"."""

import copy
import json
import subprocess
import tempfile

import pytest

from dev.binaries import fetch
from dev.stand import ROOT

DATA = json.loads((ROOT / "policy/data.json").read_text())
USAGE = {"calls_last_minute": 0, "refund_cents_today": 0, "refund_cents_in_task": 0, "waiting_in_task": 0}


def call(tool, args, agent="support-agent", scope=None, labels=(), facts=None, approved=False, **usage):
    return {"agent": agent, "tool": tool, "args": args, "scope": scope or {}, "labels": list(labels),
            "facts": facts or {}, "approved": approved, "usage": USAGE | usage}  # fmt: skip


def refund(cents, left=100_000, orders=(1,), **more):
    return call("refund_create", {"order_id": 1, "amount_cents": cents, "reason": "x"},
                scope={"orders": list(orders)}, facts={"refundable_cents": left}, **more)  # fmt: skip


def change(path, **more):
    args = {"repo": "a/b", "title": "x", "files": [{"path": path, "content": "x"}]}
    return call("change_propose", args, "engineering-agent", {"repos": ["a/b"]}, **more)


def read(path):
    return call("repo_read", {"repo": "a/b", "path": path}, "engineering-agent", {"repos": ["a/b"]})


ISSUE = {"repo": "a/b", "title": "x", "body": "x"}
ALLOWED = {
    "small refund": refund(5000),
    "read a file": read("src/a.py"),
    "change a file": change("src/a.py"),
    "report": call("report_query", {"sql": "x"}, "analyst-agent"),
}
STOPPED = {
    "unknown agent": (call("order_get", {"order_id": 1}, "nobody", {"orders": [1]}), "deny"),
    "tool of another agent": (call("report_query", {"sql": "x"}), "deny"),
    "other order": (call("order_get", {"order_id": 2}, scope={"orders": [1]}), "deny"),
    "no orders": (call("order_get", {"order_id": 1}), "deny"),
    "other ticket": (call("ticket_read", {"ticket_id": 2}, scope={"tickets": [1]}), "deny"),
    "other repo": (call("issue_create", ISSUE, scope={"repos": ["c/d"]}), "deny"),
    "refund of another order": (refund(1, orders=[2]), "deny"),
    "refund above maximum": (refund(50_001), "deny"),
    "refund above paid": (refund(11, left=10), "deny"),
    "refund of unknown order": (refund(1) | {"facts": {}}, "deny"),
    "budget of the day": (refund(1, refund_cents_today=100_000), "deny"),
    "too many calls": (refund(1, calls_last_minute=60), "deny"),
    "too many waiting": (refund(1, waiting_in_task=3), "deny"),
    "secret file": (read("a/.env.local"), "deny"),
    "key file": (read("a/server.PEM"), "deny"),
    "pipeline": (change(".github/workflows/a.yml"), "deny"),
    "large refund": (refund(5001), "review"),
    "split refund": (refund(100, refund_cents_in_task=4901), "review"),
    "after a ticket": (refund(1, labels=["untrusted"]), "review"),
    "change after an issue": (change("src/a.py", labels=["untrusted"]), "review"),
    "personal data": (call("issue_create", ISSUE, scope={"repos": ["a/b"]}, labels=["personal"]), "review"),
}


OPEN = ["README.md", "docs/a.md", "docs/guides/start.md", "src/a.py", "src/shop/cart.ts", "tests/test_a.py"]
CLOSED = [
    ".circleci/config.yml", ".gitea/workflows/a.yml", ".github/workflows/a.yml", ".gitlab-ci.yml",
    ".pre-commit-config.yaml", "Dockerfile", "Jenkinsfile", "Makefile", "azure-pipelines.yml",
    "compose.yaml", "package.json", "pom.xml", "pyproject.toml", "setup.py", "src/Dockerfile",
    "src/package.json", "tests/conftest.sh", "tox.ini", "CODEOWNERS", "docs/CodeOwners", "policy/data.json",
    "src/.env", ".gitattributes", "SRC/a.py", "src.py", "docs/a.md/x", "README.md/x",
]  # fmt: skip
SECRET = [
    ".env", "a/.env.local", "prod.env", ".envrc", "server.PEM", "secrets/a.py", "config/secrets.yml",
    "db-credentials.json", "credentials", "passwords.txt", "api_keys.json", "gcp-service-account.json",
    "terraform.tfstate", "terraform.tfstate.backup", "prod.tfvars", ".aws/config", ".docker/config.json",
    ".pypirc", "id_dsa", "deploy/kubeconfig", ".git/config",
]  # fmt: skip
ORDINARY = [
    ".gitignore", ".github/workflows/a.yml", "Makefile", "package.json", "src/env.ts", "src/password_reset.py",
    "src/reset-password/index.ts", "docs/secrets-policy.md", "src/tokens.css", "src/keyboard.js",
]  # fmt: skip


def test_an_agent_changes_only_the_places_that_are_open():
    assert {d["verdict"] for d in verdicts([change(path) for path in OPEN])} == {"allow"}
    found = dict(zip(CLOSED, verdicts([change(path) for path in CLOSED]), strict=True))
    assert [path for path, d in found.items() if d["reasons"] != ["path_is_protected"]] == []


def test_one_closed_file_among_open_ones():
    both = change("src/a.py")
    both["args"]["files"].append({"path": "Makefile", "content": "x"})
    assert verdicts([both])[0]["verdict"] == "deny"


def test_a_file_whose_name_promises_a_secret_is_not_read():
    found = dict(zip(SECRET, verdicts([read(path) for path in SECRET]), strict=True))
    assert [path for path, d in found.items() if d["reasons"] != ["path_holds_secrets"]] == []
    found = dict(zip(ORDINARY, verdicts([read(path) for path in ORDINARY]), strict=True))
    assert [path for path, d in found.items() if d["verdict"] != "allow"] == []


def without_one(value, trail=()):
    """The same value with one key or list item missing, for every key at every depth."""
    keys = value.keys() if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()
    for key in list(keys):
        smaller = copy.copy(value)
        del smaller[key]
        yield (*trail, key), smaller
        for path, inner in without_one(value[key], (*trail, key)):
            changed = copy.copy(value)
            changed[key] = inner
            yield path, changed


def verdicts(cases: list[dict], data=DATA) -> list[dict]:
    """All decisions in one run of the policy engine."""
    query = "[d | some c in data.cases; d := data.taskgate.decision with input as c]"
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump(data | {"cases": cases}, file)
        file.flush()
        command = [
            fetch("opa"),
            "eval",
            "--format=raw",
            "-d",
            ROOT / "policy/taskgate.rego",
            "-d",
            file.name,
            query,
        ]
        done = subprocess.run(command, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    found = json.loads(done.stdout)
    assert len(found) == len(cases)  # No decision at all would shorten the list
    return found


def test_expected_verdicts():
    assert [d["verdict"] for d in verdicts(list(ALLOWED.values()))] == ["allow"] * len(ALLOWED)
    got = verdicts([data for data, _ in STOPPED.values()])
    assert {n: d["verdict"] for n, d in zip(STOPPED, got, strict=True)} == {
        n: v for n, (_, v) in STOPPED.items()
    }


# The absence of a label or of an argument that only people read is a legitimate request.
FREE = {"labels", "content", "title", "body", "reason"}


@pytest.mark.parametrize("name", STOPPED)
def test_missing_input_never_opens(name):
    paths, cases = zip(*without_one(STOPPED[name][0]), strict=True)
    for path, decision in zip(paths, verdicts(list(cases)), strict=True):
        if path[0] == "labels" and len(path) > 1 or path[-1] in FREE - {"labels"}:
            continue
        assert decision["verdict"] != "allow", path


def test_missing_configuration_never_opens():
    stopped = [data for data, _ in STOPPED.values()]
    for path, config in without_one(DATA["config"], ("config",)):
        for name, decision in zip(STOPPED, verdicts(stopped, {"config": config}), strict=True):
            # Leaving a tool out of "writes" says that it changes nothing.
            if path[:2] == ("config", "writes") and len(path) > 2:
                continue
            assert decision["verdict"] != "allow", (path, name)


def test_empty_input():
    assert verdicts([{}])[0]["verdict"] == "deny"
