"""Creates the gateway tables once. Run as the owner role: TG_OWNER_DSN=... python -m taskgate.migrate"""

import os
from pathlib import Path

import psycopg


def migrate(dsn: str) -> bool:
    with psycopg.connect(dsn) as db:
        db.execute("SELECT pg_advisory_xact_lock(1)")
        if db.execute("SELECT to_regclass('public.audit')").fetchone()[0]:
            return False
        db.execute((Path(__file__).parent / "sql/001_gate.sql").read_text())
        return True


if __name__ == "__main__":
    print("Created the tables." if migrate(os.environ["TG_OWNER_DSN"]) else "Nothing to do.")
