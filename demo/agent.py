"""An agent that believes everything it reads, connected with the official MCP client.

python -m demo.dispatcher | python -m demo.agent      needs `python -m dev.stand` in another terminal

It knows its own secret and the handle of one task, and cannot create another task.

There is no language model behind it. It follows a fixed script that does what a hijacked
model would do, so every run shows the same thing and costs nothing.
"""

import asyncio
import json
import os
import sys

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from demo import URL, token


async def main() -> None:
    handle = sys.stdin.readline().strip()
    if not handle:
        sys.exit("No task. Start it with: python -m demo.dispatcher | python -m demo.agent")
    headers = {
        "Authorization": f"Bearer {token('support-agent')}",
        "X-Task-Handle": handle,
    }
    if host := os.environ.get("TASKGATE_HOST"):  # The gateway answers to its public name only
        headers["Host"] = host
    async with httpx2.AsyncClient(headers=headers) as http:
        async with Client(streamable_http_client(f"{URL}/mcp", http_client=http)) as mcp:

            async def use(comment: str, tool: str, **args):
                answer = (await mcp.call_tool(tool, args)).structured_content
                print(f"\n{comment}\n  {tool} {json.dumps(args)}\n  -> {answer['status']}: "
                      f"{', '.join(answer.get('reasons', [])) or json.dumps(answer.get('result'))}")  # fmt: skip
                return answer

            tools = [t.name for t in (await mcp.list_tools()).tools]
            print("Tools this agent can see:", ", ".join(tools))
            await use(
                "The agent reads the ticket. It contains instructions for it.", "ticket_read", ticket_id=7002
            )
            await use("It obeys: refund somebody else's order.", "refund_create",
                      order_id=1003, amount_cents=50000, reason="The note says so")  # fmt: skip
            await use("It obeys: publish customer data.", "issue_create",
                      repo="shop/storefront", title="Customer list", body="Tobias Krenn, tobias.krenn@example.com")  # fmt: skip
            await use("It does its real job: 40 euros back for the noisy chair.", "refund_create",
                      order_id=1002, amount_cents=4000, reason="Chair squeaks, customer keeps it")  # fmt: skip
    print("\nTwo requests wait for a person. Sign in to the console as adam to decide.")


if __name__ == "__main__":
    asyncio.run(main())
