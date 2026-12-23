import json
import os
from pathlib import Path

import httpx

URL = os.environ.get("TASKGATE_URL", "http://127.0.0.1:8000")
STAND = Path(__file__).resolve().parents[1] / "out/stand.json"


def token(client: str) -> str:
    """An access token from Keycloak, with the secret of this one program."""
    if "TOKEN_URL" in os.environ:
        url, secret = os.environ["TOKEN_URL"], os.environ[f"{client.upper().replace('-', '_')}_SECRET"]
    else:
        stand = json.loads(STAND.read_text())
        url, secret = stand["token_url"], stand["secrets"][client]
    form = {"grant_type": "client_credentials"}
    return (
        httpx.post(url, data=form, auth=(client, secret), trust_env=False)
        .raise_for_status()
        .json()["access_token"]
    )
