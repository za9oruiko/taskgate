"""Writes random credentials for the local demo to .env, which Git ignores."""

import os
import secrets
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / ".env"
NAMES = [
    "POSTGRES_PASSWORD",
    "TG_OWNER_PASSWORD",
    "TG_APP_PASSWORD",
    "SHOP_OWNER_PASSWORD",
    "SHOP_GATE_PASSWORD",
    "SHOP_REPORT_PASSWORD",
    "GITEA_ADMIN_PASSWORD",
    "GITEA_SECRET_KEY",
    "TG_CONSOLE_SECRET",
    "SUPPORT_AGENT_SECRET",
    "ANALYST_AGENT_SECRET",
    "ENGINEERING_AGENT_SECRET",
    "DISPATCHER_SECRET",
    "NEWSLETTER_TOOL_SECRET",
    "OLIVIA_PASSWORD",
    "ADAM_PASSWORD",
    "BIANCA_PASSWORD",
    "VICTOR_PASSWORD",
]

try:
    # O_EXCL keeps an existing file, which may belong to a running demo.
    handle = os.open(TARGET, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    sys.exit(".env already exists. Keep it, or delete it after `docker compose down -v`.")
values = {name: secrets.token_hex(24) for name in NAMES}
with os.fdopen(handle, "w") as file:
    file.writelines(f"{name}={value}\n" for name, value in values.items())
print("Wrote .env. Sign in to the console with:")
print(f"  olivia  {values['OLIVIA_PASSWORD']}  stops tasks and agents")
print(f"  adam    {values['ADAM_PASSWORD']}  approves or rejects")
