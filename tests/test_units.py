"""Pieces that need no server."""

import asyncio
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from taskgate.audit import Broken, check_signature, sign, verify
from taskgate.errors import Refused
from taskgate.identity import Identity
from taskgate.tools import TOOLS, check_arguments, fingerprint, for_log, hidden, hide_secrets, tidy

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
GOOD = {"iss": "https://id.example", "aud": "gate", "sub": "1", "azp": "agent", "typ": "Bearer"}


class OneKey:
    async def get(self, kid):
        return KEY.public_key()


def claims(**changes):
    now = int(time.time())
    body = {k: v for k, v in (GOOD | {"iat": now, "exp": now + 60} | changes).items() if v is not None}
    token = jwt.encode(body, KEY, "RS256", headers={"kid": "k"})
    return asyncio.run(Identity("https://id.example", OneKey()).claims(token, "gate"))


def test_good_token():
    assert claims()["azp"] == "agent"


@pytest.mark.parametrize(
    "changes",
    [
        {"exp": int(time.time()) - 60},
        {"exp": None},
        {"nbf": int(time.time()) + 600},
        {"iss": "https://other.example"},
        {"aud": "other"},
        {"aud": None},
        {"azp": None},
        {"typ": "ID"},
        {"typ": None},
    ],
    ids=str,
)
def test_bad_token(changes):
    assert claims(**changes) is None


@pytest.mark.parametrize("token", ["", "a.b.c", "é", "x" * 10_000])
def test_garbage_instead_of_a_token(token):
    assert asyncio.run(Identity("https://id.example", OneKey()).claims(token, "gate")) is None


@pytest.mark.parametrize(
    "path",
    [
        "../a",
        "a/../b",
        "./a",
        "/a",
        "a//b",
        "a/",
        "a\\b",
        "%2eenv",
        "a\nb",
        "a/.",
        "a./b",
        "a /b",
        "ａ.py",
        "",
    ],
)
def test_path_is_refused(path):
    with pytest.raises(Refused):
        check_arguments(TOOLS["repo_read"], {"repo": "shop/storefront", "path": path})


@pytest.mark.parametrize("path", ["a", "src/a.py", ".github/x", "my notes/a-b_c.txt"])
def test_path_is_plain(path):
    check_arguments(TOOLS["repo_read"], {"repo": "shop/storefront", "path": path})


def test_true_is_not_a_number():
    with pytest.raises(Refused):
        check_arguments(TOOLS["order_get"], {"order_id": True})


def test_fingerprint_ignores_order_only():
    assert fingerprint({"a": 1, "b": 2}) == fingerprint({"b": 2, "a": 1})
    assert fingerprint({"a": 1}) != fingerprint({"a": "1"})


def test_every_argument_reaches_the_log_as_value_or_hash():
    for tool in TOOLS.values():
        args = {
            name: [{"path": "a", "content": "b"}] if name == "files" else "text" for name in tool.properties
        }
        shown = for_log(tool, args)
        assert {"files" if k == "paths" else k for k in shown} == set(args)


DASHES = "-" * 5  # Written out, these made-up keys would set off the secret scanner in CI


@pytest.mark.parametrize(
    "secret",
    [
        f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nabc\n{DASHES}END RSA PRIVATE KEY{DASHES}",
        f"{DASHES}BEGIN PRIVATE KEY{DASHES}\ncut off",
        "AKIA" + "A" * 16,
        "ghp_" + "a" * 36,
        "postgres://user:hunter22@",
    ],
)
def test_secret_is_removed(secret):
    assert secret not in json.dumps(hide_secrets({"a": [f"before {secret} after"]}))
    assert "before" in str(hide_secrets({"a": [f"before {secret}"]}))


# ---- arguments ----


@pytest.mark.parametrize(
    "char",
    [
        "\u200b",
        "\u202e",
        "\u034f",
        "\u2028",
        "\u2800",
        "\u3164",
        "\ufe01",
        "\U000e0101",
        "\U00016fe4",
        "\U0001d159",
        "\u0378",
    ],
)
def test_characters_nobody_sees(char):
    assert hidden(f"Agreed{char} with boss")


@pytest.mark.parametrize(
    "text",
    [
        "Grüße, 40 € zurück",
        "Обед\n\tв 12",
        "注文を確認",
        "Careful \u26a0\ufe0f",
        "Done ✅",
        "Step 1\ufe0f\u20e3",
    ],
)
def test_ordinary_text_is_not_hidden(text):
    assert not hidden(text)


def test_text_is_tidied():
    args = {
        "title": " Two\t \u2003blanks \n",
        "body": "One  \t two \t\n\n\n\n    code\u2003 x\n\t\n",
        "repo": "a/b",
    }
    assert tidy(args) == {"title": "Two blanks", "body": "One two\n\n    code x", "repo": "a/b"}
    assert tidy({"title": 5, "body": None, "files": [{"content": " \t"}]})["files"] == [{"content": " \t"}]


def test_selectors_do_not_ride_on_an_emoji():
    assert hidden("\u26a0\ufe0f\ufe0f") and hidden("a\ufe0f")


@pytest.mark.parametrize("number", [100.0, 1e2, True, "100"])
def test_only_whole_numbers(number):
    args = {"order_id": 1, "amount_cents": number, "reason": "Test"}
    with pytest.raises(Refused):
        check_arguments(TOOLS["refund_create"], args)


# ---- the log ----


def chain(count=5):
    import hashlib

    rows, last = [], b""
    for seq in range(1, count + 1):
        entry = json.dumps({"seq": seq, "kind": "allow"})
        digest = hashlib.sha256(last + entry.encode()).digest()
        rows.append((seq, entry, last, digest))
        last = digest
    return rows


def test_intact_log():
    rows = chain()
    assert verify(rows) == (5, rows[-1][3].hex())


@pytest.mark.parametrize(
    "damage",
    [
        lambda r: r.pop(2),
        lambda r: r.pop(0),
        lambda r: r.insert(1, r.pop(2)),
        lambda r: r.__setitem__(2, (3, r[2][1].replace("allow", "deny"), *r[2][2:])),
        lambda r: r.__setitem__(slice(2, 3), [chain(3)[2][:3] + (b"x" * 32,)]),
    ],
)
def test_damaged_log(damage):
    rows = chain()
    damage(rows)
    with pytest.raises(Broken):
        verify(rows)


def test_signed_head_shows_what_the_chain_cannot():
    key, rows = Ed25519PrivateKey.generate(), chain()
    head = sign(*verify(rows), key)
    check_signature(head, key.public_key())
    verify(rows[:3])  # A log that lost its end is a valid chain
    with pytest.raises(Broken, match="ends before"):
        verify(rows[:3], head)
    with pytest.raises(Broken, match="not the one that was signed"):
        verify(chain(5)[:4] + [forged(rows)], head)
    with pytest.raises(Broken, match="signature"):
        check_signature(head | {"seq": 3}, key.public_key())


def forged(rows):
    import hashlib

    entry = json.dumps({"seq": 5, "kind": "other"})
    return 5, entry, rows[3][3], hashlib.sha256(rows[3][3] + entry.encode()).digest()
