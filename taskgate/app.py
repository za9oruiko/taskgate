"""Puts the two doors and the recovery loop into one process."""

import asyncio
import contextlib

from fastapi import FastAPI

from taskgate import console, mcp_server
from taskgate.config import Settings
from taskgate.connectors import Company, Gitea, Shop
from taskgate.errors import Refused
from taskgate.gate import Gate
from taskgate.identity import Identity, Keys
from taskgate.policy import Policy

HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def create_app(settings: Settings) -> FastAPI:
    shop = Shop(settings.shop_dsn, settings.report_dsn)
    company = Company(shop, Gitea(settings.gitea_url, settings.gitea_token))
    gate = Gate(settings, Policy(settings.opa_url), company)
    identity = Identity(settings.issuer, Keys(f"{settings.keycloak_url}/protocol/openid-connect/certs"))
    server, mcp_app = mcp_server.build(gate, identity, settings)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        async with gate.pool, shop.gate, shop.report, server.session_manager.run():
            worker = asyncio.create_task(gate.recover_forever()) if settings.worker else None
            try:
                yield
            finally:
                if worker:
                    worker.cancel()

    app = FastAPI(title="TaskGate", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings, app.state.gate, app.state.identity = settings, gate, identity
    app.add_exception_handler(Refused, console.refused)

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    app.include_router(console.router)
    app.mount("/", mcp_app)
    return app
