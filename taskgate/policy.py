"""Asks Open Policy Agent. No answer, or an answer it does not understand, means no."""

import hashlib
import time

import httpx

from taskgate.errors import Refused

VERDICTS = {"allow", "review", "deny"}


class Policy:
    def __init__(self, url: str):
        self.http = httpx.AsyncClient(base_url=url, timeout=2, trust_env=False)
        self._revision = ("", 0.0)

    async def _ask(self, path: str, data: dict):
        try:
            reply = await self.http.post(f"/v1/data/taskgate/{path}", json={"input": data})
            reply.raise_for_status()
            return reply.json()["result"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
            raise Refused("policy_unavailable", counts=False) from error

    async def decide(self, data: dict) -> tuple[str, list[str]]:
        answer = await self._ask("decision", data)
        try:
            verdict, reasons = answer["verdict"], list(answer["reasons"])
        except (KeyError, TypeError) as error:
            raise Refused("policy_unavailable", counts=False) from error
        if verdict not in VERDICTS or (verdict == "allow") != (not reasons):
            raise Refused("policy_unavailable", counts=False)
        return verdict, reasons

    async def tools_for(self, agent: str) -> set[str]:
        return set((await self._ask("tools_for", {})).get(agent, []))

    async def revision(self) -> str:
        """Hash of the rules and limits in force, so the log says which ones decided."""
        value, read_at = self._revision
        if time.monotonic() - read_at > 5 or not value:
            try:
                rules = (await self.http.get("/v1/policies")).raise_for_status().json()["result"]
                limits = (await self.http.get("/v1/data/config")).raise_for_status().text
            except (httpx.HTTPError, ValueError, KeyError) as error:
                raise Refused("policy_unavailable", counts=False) from error
            text = "\n".join(sorted(rule["raw"] for rule in rules)) + limits
            value = hashlib.sha256(text.encode()).hexdigest()[:16]
            self._revision = (value, time.monotonic())
        return value

    async def ready(self) -> bool:
        try:
            return bool(await self.revision())
        except Refused:
            return False
