"""Verifies tokens from Keycloak. Nothing in a request is believed before this."""

import time

import httpx
import jwt

SKEW = 5


class Keys:
    """Public keys of the realm, fetched again when an unknown key ID appears."""

    def __init__(self, url: str):
        self.url = url
        self.http = httpx.AsyncClient(timeout=5, trust_env=False)
        self.keys: dict[str, jwt.PyJWK] = {}
        self.fetched = 0.0

    async def get(self, kid: str | None) -> jwt.PyJWK:
        # The wait stops made-up key IDs from turning into load on Keycloak.
        if kid not in self.keys and time.monotonic() - self.fetched > 10:
            reply = (await self.http.get(self.url)).raise_for_status()
            found = [k for k in reply.json()["keys"] if k.get("use") == "sig" and k["alg"] == "RS256"]
            self.keys = {k["kid"]: jwt.PyJWK(k) for k in found}
            self.fetched = time.monotonic()
        if kid not in self.keys:
            raise jwt.InvalidKeyError("unknown key")
        return self.keys[kid]


class Identity:
    def __init__(self, issuer: str, keys: Keys):
        self.issuer = issuer
        self.keys = keys

    async def claims(self, token: str, audience: str, kind: str = "Bearer") -> dict | None:
        """The verified claims, or None. `kind` keeps ID tokens from passing as access tokens."""
        try:
            key = await self.keys.get(jwt.get_unverified_header(token).get("kid"))
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],  # Never taken from the token
                audience=audience,
                issuer=self.issuer,
                leeway=SKEW,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "azp"]},
            )
        except (jwt.PyJWTError, httpx.HTTPError, KeyError, ValueError):
            return None
        return claims if claims.get("typ") == kind else None


def roles(claims: dict) -> set[str]:
    return set(claims.get("realm_access", {}).get("roles", []))
