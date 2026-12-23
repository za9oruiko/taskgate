"""Checks the audit log without trusting the database that stores it.

python -m taskgate.audit keygen  FILE               new signing key, keep it off this machine
python -m taskgate.audit sign    KEY > head.json    sign the newest entry, store it elsewhere
python -m taskgate.audit verify  [head.json PUBLIC_KEY]

The chain shows edits in the middle. Only a signed head stored elsewhere shows that the end
was cut off or that the whole log was written again.
"""

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class Broken(Exception):
    pass


def verify(rows, head: dict | None = None) -> tuple[int, str]:
    """`rows` are (seq, entry, prev, hash) in order. Returns the last number and hash."""
    last_hash, count, head_seen = b"", 0, head is None
    for seq, entry, prev, stored in rows:
        prev, stored = bytes(prev), bytes(stored)
        count += 1
        if seq != count:
            raise Broken(f"entry {count} is missing")
        if json.loads(entry)["seq"] != seq:
            raise Broken(f"entry {seq} carries another number")
        if prev != last_hash:
            raise Broken(f"entry {seq} does not follow entry {seq - 1}")
        if hashlib.sha256(prev + entry.encode()).digest() != stored:
            raise Broken(f"entry {seq} was changed")
        last_hash = stored
        if head and seq == head["seq"]:
            if stored.hex() != head["hash"]:
                raise Broken(f"entry {seq} is not the one that was signed")
            head_seen = True
    if not head_seen:
        raise Broken(f"the log ends before signed entry {head['seq']}")
    return count, last_hash.hex()


def message(head: dict) -> bytes:
    return f"taskgate-audit-head:{head['seq']}:{head['hash']}".encode()


def sign(seq: int, digest: str, key: Ed25519PrivateKey) -> dict:
    head = {"seq": seq, "hash": digest}
    return head | {"signature": base64.b64encode(key.sign(message(head))).decode()}


def check_signature(head: dict, key: Ed25519PublicKey) -> None:
    try:
        key.verify(base64.b64decode(head["signature"]), message(head))
    except (InvalidSignature, ValueError, KeyError) as error:
        raise Broken("the signature of the head is not valid") from error


def rows(dsn: str):
    with psycopg.connect(dsn) as db, db.cursor(name="audit") as cursor:
        cursor.execute("SELECT seq, entry, prev, hash FROM audit ORDER BY seq")
        yield from cursor


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("action", choices=["keygen", "sign", "verify"])
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()
    if args.action == "keygen":
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with os.fdopen(os.open(args.files[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(private)
        print(
            key.public_key()
            .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            .decode(),
            end="",
        )
        return
    try:
        head = None
        if args.action == "verify" and args.files:
            head = json.loads(args.files[0].read_text())
            check_signature(head, serialization.load_pem_public_key(args.files[1].read_bytes()))
        count, digest = verify(rows(os.environ["TG_DSN"]), head)
    except Broken as error:
        sys.exit(f"BROKEN: {error}")
    if args.action == "sign":
        key = serialization.load_pem_private_key(args.files[0].read_bytes(), password=None)
        print(json.dumps(sign(count, digest, key)))
    else:
        print(f"OK: {count} entries" + (f", signed up to {head['seq']}" if head else ""))


if __name__ == "__main__":
    main()
