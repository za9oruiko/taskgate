"""Settings. Everything comes from the environment, nothing has a default secret."""

import os
from dataclasses import dataclass, fields
from pathlib import Path


def read(name: str) -> str | None:
    """NAME, or the content of the file that NAME_FILE points to."""
    if path := os.environ.get(f"{name}_FILE"):
        return Path(path).read_text().strip()
    return os.environ.get(name)


@dataclass(frozen=True)
class Settings:
    dsn: str  # Gateway state, role tg_app
    shop_dsn: str  # Company database, role shop_gate
    report_dsn: str  # Company database, role shop_report
    opa_url: str
    gitea_url: str
    gitea_token: str
    issuer: str  # As written in the tokens, and as the browser reaches it
    keycloak_url: str  # The same realm as this process reaches it
    public_url: str
    console_secret: str
    waiting_minutes: int = 15
    max_denials: int = 5
    lease_seconds: int = 30
    worker: bool = True

    @property
    def mcp_audience(self) -> str:
        return f"{self.public_url}/mcp"

    @property
    def api_audience(self) -> str:
        return f"{self.public_url}/api"

    @classmethod
    def from_env(cls) -> "Settings":
        found = {f.name: read(f"TG_{f.name.upper()}") for f in fields(cls)}
        optional = {"waiting_minutes", "max_denials", "lease_seconds", "worker"}
        missing = [f"TG_{k.upper()}" for k, v in found.items() if not v and k not in optional]
        if missing:
            raise SystemExit("Missing settings: " + ", ".join(missing))
        values = {k: v for k, v in found.items() if v and k not in optional}
        for name in optional - {"worker"}:
            if found[name]:
                values[name] = int(found[name])
        return cls(**values, worker=found["worker"] != "off")
