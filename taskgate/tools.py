"""The complete list of what an agent can ask for.

There is no generic "run" or "fetch" tool, and no tool that approves, merges or grants
anything. What is missing here cannot be reached, whatever the policy says.
"""

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field

from jsonschema import Draft202012Validator
from jsonschema.validators import extend

from taskgate.errors import Refused

ID = {"type": "integer", "minimum": 1, "maximum": 2_147_483_647}
REPO = {"type": "string", "pattern": r"^[a-z0-9][a-z0-9_-]{0,38}/[a-z0-9][a-z0-9_-]{0,98}$"}
PATH = {"type": "string", "minLength": 1, "maxLength": 200}
TITLE = {"type": "string", "minLength": 3, "maxLength": 120}
BODY = {"type": "string", "minLength": 1, "maxLength": 4000}


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    properties: dict
    write: bool = False
    labels: tuple[str, ...] = ()  # What the task has seen after reading this
    logged: tuple[str, ...] = ()  # Arguments kept readable in the audit log
    schema: dict = field(init=False)

    def __post_init__(self):
        schema = {
            "type": "object",
            "properties": self.properties,
            "required": list(self.properties),
            "additionalProperties": False,
        }
        object.__setattr__(self, "schema", schema)


TOOLS = {
    tool.name: tool
    for tool in (
        Tool(
            "order_get",
            "Read one order: product, amount paid, amount refunded, customer name.",
            {"order_id": ID},
            labels=("personal",),
            logged=("order_id",),
        ),
        Tool(
            "ticket_read",
            "Read one support ticket. The text was written by a customer.",
            {"ticket_id": ID},
            labels=("personal", "untrusted"),
            logged=("ticket_id",),
        ),
        Tool(
            "refund_create",
            "Refund part of an order. Amounts are in euro cents. A person may have to approve it.",
            {
                "order_id": ID,
                "amount_cents": {"type": "integer", "minimum": 1, "maximum": 100_000_000},
                "reason": {"type": "string", "minLength": 3, "maxLength": 300},
            },
            write=True,
            logged=("order_id", "amount_cents"),
        ),
        Tool(
            "report_query",
            "Run one SELECT on the views orders(id, product, paid_cents, status, ordered_on, city) "
            "and refunds(order_id, amount_cents, refunded_on). Returns up to 200 rows.",
            {"sql": {"type": "string", "minLength": 8, "maxLength": 4000}},
        ),
        Tool(
            "repo_read",
            "Read one text file from the main branch of a repository.",
            {"repo": REPO, "path": PATH},
            logged=("repo", "path"),
        ),
        Tool(
            "issue_read",
            "Read one issue. Anyone who can open an issue wrote this text.",
            {"repo": REPO, "number": ID},
            labels=("untrusted",),
            logged=("repo", "number"),
        ),
        Tool(
            "issue_create",
            "Open an issue in a repository. A person may have to approve it.",
            {"repo": REPO, "title": TITLE, "body": BODY},
            write=True,
            logged=("repo",),
        ),
        Tool(
            "change_propose",
            "Put complete new versions of up to 10 files on a new branch and open a pull request. "
            "It never changes the main branch. A person may have to approve it.",
            {
                "repo": REPO,
                "title": TITLE,
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": PATH,
                            "content": {"type": "string", "maxLength": 50_000},
                        },
                        "required": ["path", "content"],
                        "additionalProperties": False,
                    },
                },
            },
            write=True,
            logged=("repo",),
        ),
        Tool(
            "call_status",
            "Ask what happened to an earlier call of this task that waits for a person.",
            {"call_id": {"type": "string", "pattern": "^[0-9a-f-]{36}$"}},
            logged=("call_id",),
        ),
    )
}

# JSON Schema calls 100.0 an integer. PostgreSQL does not, and would stop a call halfway.
Validator = extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int),
)
VALIDATORS = {name: Validator(tool.schema) for name, tool in TOOLS.items()}


def tidy(args: dict) -> dict:
    """One blank between words and none at the end of a line, before anybody sees or hashes the text.
    A row of blanks and tabs can carry a message that no approver would notice."""
    done = dict(args)
    for name in done.keys() & {"title", "reason"}:
        if isinstance(done[name], str):
            done[name] = " ".join(EMOJI.sub("", done[name]).split())
    if isinstance(done.get("body"), str):
        lines = []
        for line in EMOJI.sub("", done["body"]).expandtabs(4).split("\n"):
            indent = len(line) - len(line.lstrip())
            lines.append((" " * indent + " ".join(line.split())).rstrip())
        done["body"] = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip("\n")
    return done


def check_arguments(tool: Tool, args: dict) -> None:
    """Refuse anything outside the declared shape. Mistakes do not count as attacks."""
    if next(VALIDATORS[tool.name].iter_errors(args), None):
        raise Refused("bad_arguments", counts=False)
    for text in strings(args):
        if hidden(text):
            raise Refused("hidden_characters")
    paths = [args["path"]] if "path" in args else [f["path"] for f in args.get("files", [])]
    for path in paths:
        if not plain_path(path):
            raise Refused("path_not_plain")
    if len(set(map(str.lower, paths))) != len(paths):
        raise Refused("bad_arguments", counts=False)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


# Characters that Unicode asks programs to show as nothing (Default_Ignorable_Code_Point), and
# blanks that do not look like a character. Categories alone miss them: a variation selector is a
# "mark" and the Hangul filler a "letter".
BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2028\u2029\u2065\u2800\u3164\ufe00-\ufe0f\uffa0"
    "\ufff0-\ufff8\U00016fe4\U0001d159\U000e0000-\U000e0fff]"
)
# One selector after a symbol is how many programs write an emoji, and 1\ufe0f\u20e3 is a keycap.
EMOJI = re.compile("(?<=[0-9#*])\ufe0f(?=\u20e3)|(?<=[\u00a9\u00ae\u203c-\u3299\U0001f000-\U0001faff])\ufe0f")


def hidden(text: str) -> bool:
    """Characters a person cannot see when they approve the text."""
    return bool(BLANK.search(EMOJI.sub("", text))) or any(
        c not in "\n\t" and unicodedata.category(c) in ("Cc", "Cf", "Cn", "Co", "Cs") for c in text
    )


def plain_path(path: str) -> bool:
    """Only paths that every program reads the same way."""
    return bool(re.fullmatch(r"[A-Za-z0-9._/ -]+", path)) and all(
        part not in ("", ".", "..") and part == part.strip(" ") and not part.endswith(".")
        for part in path.split("/")
    )


def fingerprint(args: dict) -> str:
    text = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def for_log(tool: Tool, args: dict) -> dict:
    """Free text may hold personal data, so the log keeps its hash and length only."""
    shown = {name: args[name] for name in tool.logged if name in args}
    for name in args.keys() - shown.keys():
        if name == "files":
            shown["paths"] = [f["path"] for f in args["files"]]
        else:
            shown[name] = {"sha256": fingerprint({name: args[name]})[:16], "chars": len(str(args[name]))}
    return shown


# Shapes of well-known credentials. A safety net for files nobody expected to hold one.
SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|\b[a-z][a-z0-9+]*://[^\s:/@]+:[^\s:/@]{3,}@"
)


def hide_secrets(value):
    if isinstance(value, str):
        return SECRETS.sub("[secret removed]", value)
    if isinstance(value, dict):
        return {k: hide_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [hide_secrets(v) for v in value]
    return value
