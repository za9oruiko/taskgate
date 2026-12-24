"""The door for people: sign-in through Keycloak, tasks, approvals, stop buttons, the log."""

import base64
import hashlib
import json
import secrets
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlencode
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from taskgate.errors import Refused, Unavailable
from taskgate.gate import digest, many, one
from taskgate.identity import roles

WEB = Path(__file__).parent / "web"
SESSION = "taskgate_session"
LOGIN = "taskgate_login"
router = APIRouter()


class Person(BaseModel):
    name: str
    roles: set[str]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NewTask(Strict):
    agent: str = Field(max_length=64)
    purpose: str = Field(min_length=3, max_length=300)
    scope: dict[Literal["orders", "tickets", "repos"], Annotated[list[int | str], Field(max_length=20)]]
    minutes: int = Field(default=30, ge=1, le=240)


class Answer(Strict):
    approve: bool
    args_hash: str = Field(min_length=64, max_length=64)


class Switch(Strict):
    enabled: bool


def cookie(request: Request, response, name: str, value: str, seconds: int) -> None:
    secure = request.app.state.settings.public_url.startswith("https://")
    response.set_cookie(name, value, max_age=seconds, httponly=True, samesite="lax", secure=secure)


async def person(request: Request) -> Person:
    app = request.app.state
    changes = request.method != "GET"
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):  # A program that hands out tasks
        claims = await app.identity.claims(header[7:], app.settings.api_audience)
        if claims is None or "dispatcher" not in roles(claims):
            raise HTTPException(401)
        return Person(name=f"service:{claims['azp']}", roles={"dispatcher"})
    if changes and request.headers.get("origin") != app.settings.public_url:
        raise HTTPException(403, "wrong_origin")
    async with app.gate.pool.connection() as db:
        row = await one(
            db,
            "SELECT username, roles FROM sessions WHERE id_hash = %s AND expires_at > now()",
            digest(request.cookies.get(SESSION, "")),
        )
    if row is None:
        raise HTTPException(401)
    return Person(name=row["username"], roles=row["roles"])


def needs(*wanted: str):
    async def check(who: Annotated[Person, Depends(person)]) -> Person:
        if not who.roles & set(wanted):
            raise HTTPException(403, "role_missing")
        return who

    return Depends(check)


# ---- sign-in: authorization code with PKCE ----


@router.get("/login")
async def login(request: Request):
    app = request.app.state
    state, browser, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(4))
    async with app.gate.pool.connection() as db:
        await db.execute("DELETE FROM logins WHERE expires_at < now()")
        await db.execute(
            "INSERT INTO logins VALUES (%s, %s, %s, %s, now() + interval '5 minutes')",
            (digest(state), digest(browser), verifier, nonce),
        )
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    query = {
        "client_id": "taskgate-console",
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": f"{app.settings.public_url}/callback",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge.decode(),
        "code_challenge_method": "S256",
    }
    response = RedirectResponse(f"{app.settings.issuer}/protocol/openid-connect/auth?{urlencode(query)}", 303)
    cookie(request, response, LOGIN, browser, 300)
    return response


@router.get("/callback")
async def callback(request: Request, state: str = "", code: str = ""):
    app = request.app.state
    async with app.gate.pool.connection() as db:
        # Used once, and only by the browser that started it.
        started = await one(
            db,
            "DELETE FROM logins WHERE state_hash = %s AND browser_hash = %s AND expires_at > now() RETURNING *",
            digest(state), digest(request.cookies.get(LOGIN, "")),
        )  # fmt: skip
    if started is None or not code:
        raise HTTPException(400, "sign_in_expired")
    form = {
        "grant_type": "authorization_code",
        "client_id": "taskgate-console",
        "client_secret": app.settings.console_secret,
        "code": code,
        "code_verifier": started["verifier"],
        "redirect_uri": f"{app.settings.public_url}/callback",
    }
    async with httpx.AsyncClient(timeout=8, trust_env=False) as http:
        answer = await http.post(f"{app.settings.keycloak_url}/protocol/openid-connect/token", data=form)
    if not answer.is_success:
        raise HTTPException(400, "sign_in_failed")
    token = answer.json()["id_token"]
    claims = await app.identity.claims(token, "taskgate-console", kind="ID")
    if claims is None or claims.get("nonce") != started["nonce"]:
        raise HTTPException(400, "sign_in_failed")
    known = sorted(roles(claims) & {"operator", "approver"})
    session = secrets.token_urlsafe(32)
    async with app.gate.pool.connection() as db:
        await db.execute("DELETE FROM sessions WHERE expires_at < now()")
        await db.execute(
            "INSERT INTO sessions VALUES (%s, %s, %s, now() + interval '1 hour', %s)",
            (digest(session), claims["preferred_username"], known, token),
        )
    response = RedirectResponse("/", 303)
    cookie(request, response, SESSION, session, 3600)
    response.delete_cookie(LOGIN)
    return response


@router.post("/logout")
async def logout(request: Request, _: Annotated[Person, Depends(person)]):
    """Ends the session here and says where the browser ends the one at Keycloak. Otherwise the next
    person at this computer would be signed in under the same name, without a password."""
    app = request.app.state
    async with app.gate.pool.connection() as db:
        ended = await one(
            db,
            "DELETE FROM sessions WHERE id_hash = %s RETURNING id_token",
            digest(request.cookies.get(SESSION, "")),
        )
    if ended is None:
        raise HTTPException(401)
    query = {"id_token_hint": ended["id_token"], "post_logout_redirect_uri": f"{app.settings.public_url}/"}
    return {"next": f"{app.settings.issuer}/protocol/openid-connect/logout?{urlencode(query)}"}


# ---- work ----


@router.get("/api/me")
async def me(who: Annotated[Person, Depends(person)]):
    return {"name": who.name, "roles": sorted(who.roles)}


@router.post("/api/tasks", status_code=201)
async def create_task(
    request: Request, body: NewTask, who: Annotated[Person, needs("operator", "dispatcher")]
):
    return await request.app.state.gate.create_task(
        who.name, body.agent, body.purpose, body.scope, body.minutes
    )


@router.post("/api/tasks/{task_id}/close")
async def close_task(request: Request, task_id: UUID, who: Annotated[Person, needs("operator")]):
    await request.app.state.gate.close_task(who.name, task_id)
    return {}


@router.post("/api/agents/{name}")
async def set_agent(request: Request, name: str, body: Switch, who: Annotated[Person, needs("operator")]):
    await request.app.state.gate.set_agent(who.name, name, body.enabled)
    return {}


@router.post("/api/calls/{call_id}")
async def answer(request: Request, call_id: UUID, body: Answer, who: Annotated[Person, needs("approver")]):
    try:
        outcome = await request.app.state.gate.answer(who.name, call_id, body.approve, body.args_hash)
    except Unavailable as error:
        raise HTTPException(503, "system_unavailable") from error
    return outcome.to_agent()


@router.get("/api/overview")
async def overview(request: Request, who: Annotated[Person, needs("operator", "approver")]):
    async with request.app.state.gate.pool.connection() as db:
        return {
            "waiting": await many(
                db,
                "SELECT c.id, c.agent, c.tool, c.args, c.args_hash, c.reasons, c.created_at, c.expires_at,"
                " t.purpose, t.created_by, t.labels, t.created_by = %s AS own FROM calls c"
                " JOIN tasks t ON t.id = c.task_id WHERE c.state = 'waiting' AND c.expires_at > now()"
                " ORDER BY c.created_at",
                who.name,
            ),
            "tasks": await many(
                db,
                "SELECT id, agent, purpose, scope, created_by, labels, denials, expires_at,"
                " CASE WHEN state = 'active' AND expires_at <= now() THEN 'expired' ELSE state END AS state"
                " FROM tasks ORDER BY created_at DESC LIMIT 50",
            ),
            "agents": await many(db, "SELECT name, enabled FROM agents ORDER BY name"),
            "log": [
                json.loads(row["entry"])
                for row in await many(db, "SELECT entry FROM audit ORDER BY seq DESC LIMIT 100")
            ],
        }


@router.get("/ready")
async def ready(request: Request):
    app = request.app.state
    async with app.gate.pool.connection() as db:
        await db.execute("SELECT 1 FROM agents")
    if not await app.gate.policy.ready():
        raise HTTPException(503, "policy_unavailable")
    return {"ready": True}


@router.get("/", include_in_schema=False)
async def page():
    return FileResponse(WEB / "index.html")


@router.get("/{name}", include_in_schema=False)
async def asset(name: Literal["app.js", "style.css"]):
    return FileResponse(WEB / name)


async def refused(_: Request, error: Refused):
    return JSONResponse({"detail": error.codes[0]}, 409)
