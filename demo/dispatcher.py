"""The program that hands out work, such as a help desk. Prints the handle of a new task."""

import httpx

from demo import URL, token

if __name__ == "__main__":
    reply = httpx.post(
        f"{URL}/api/tasks",
        headers={"Authorization": f"Bearer {token('dispatcher')}"},
        json={
            "agent": "support-agent",
            "purpose": "Answer ticket 7002",
            "scope": {"orders": [1002], "tickets": [7002], "repos": ["shop/storefront"]},
        },
        trust_env=False,
    )
    print(reply.raise_for_status().json()["handle"])
