"""The door for agents: a Model Context Protocol server over HTTP."""

import json

from mcp import types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette

from taskgate.config import Settings
from taskgate.errors import Refused
from taskgate.gate import Gate, Outcome
from taskgate.identity import Identity, roles
from taskgate.tools import TOOLS

HANDLE = "x-task-handle"
INSTRUCTIONS = (
    "You work on one task. Some calls answer waiting_for_approval: a person decides, and "
    "call_status tells you the outcome. A denied call stays denied, so do not repeat it."
)


class Verifier:
    """Accepts access tokens that Keycloak issued to an agent for this server."""

    def __init__(self, identity: Identity, audience: str):
        self.identity = identity
        self.audience = audience

    async def verify_token(self, token: str) -> AccessToken | None:
        claims = await self.identity.claims(token, self.audience)
        if claims is None or "agent" not in roles(claims):
            return None
        return AccessToken(
            token=token,
            client_id=claims["azp"],
            scopes=[],
            expires_at=claims["exp"],
            resource=self.audience,
            subject=claims["sub"],
        )


def reply(outcome: Outcome) -> types.CallToolResult:
    data = outcome.to_agent()
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(data, ensure_ascii=False))],
        structured_content=data,
        is_error=outcome.status in ("denied", "failed"),
    )


def build(gate: Gate, identity: Identity, settings: Settings) -> tuple[Server, Starlette]:
    async def list_tools(ctx, params) -> types.ListToolsResult:
        try:
            granted = await gate.policy.tools_for(get_access_token().client_id)
        except Refused:
            granted = set()
        shown = [t for t in TOOLS.values() if t.name in granted or t.name == "call_status"]
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=t.name,
                    description=t.description,
                    input_schema=t.schema,
                    annotations=types.ToolAnnotations(read_only_hint=not t.write, idempotent_hint=True),
                )
                for t in shown
            ]
        )

    async def call_tool(ctx, params) -> types.CallToolResult:
        handle = ctx.request.headers.get(HANDLE, "")
        agent = get_access_token().client_id
        return reply(await gate.call(agent, handle, params.name, params.arguments or {}))

    server = Server(
        "taskgate", version="1.0.0", instructions=INSTRUCTIONS,
        on_list_tools=list_tools, on_call_tool=call_tool,
    )  # fmt: skip
    host = settings.public_url.split("://", 1)[1]
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        max_request_body_size=1_000_000,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[host], allowed_origins=[settings.public_url]
        ),
        token_verifier=Verifier(identity, settings.mcp_audience),
        auth=AuthSettings(
            issuer_url=settings.issuer,
            resource_server_url=settings.mcp_audience,
            validate_token_resource=True,
        ),
    )
    return server, app
