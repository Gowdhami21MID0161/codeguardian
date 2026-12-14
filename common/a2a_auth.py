"""Service-to-service tokens for A2A calls (CLAUDE.md rule 9: only the Orchestrator may call agents).

A token is `base64url(claims).base64url(hmac_sha256(secret, claims))` with claims
{iss: caller, aud: target agent, cid: correlation id, iat, exp}. Short-lived and bound to one audience,
so a token minted for the scanner cannot be replayed against the PR gate. The shared secret comes from
the environment (Key Vault reference in Container Apps, Phase 12); with Entra ID available the same
check can switch to managed-identity tokens without touching the agents.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time


class AuthError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mint(secret: str, *, issuer: str, audience: str, correlation_id: str | None, ttl: int = 120) -> str:
    if not secret or len(secret) < 32:
        raise AuthError("A2A_AUTH_SECRET must be at least 32 characters")
    now = int(time.time())
    claims = {"iss": issuer, "aud": audience, "cid": correlation_id, "iat": now, "exp": now + ttl}
    body = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = _b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify(token: str, secret: str, *, audience: str, allowed_issuers: set[str], leeway: int = 5) -> dict:
    """Return the claims, or raise AuthError. Constant-time signature check before parsing claims."""
    if not secret:
        raise AuthError("server has no A2A_AUTH_SECRET configured")
    try:
        body, sig = token.split(".")
    except ValueError as e:
        raise AuthError("malformed token") from e
    expected = _b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise AuthError("bad signature")
    try:
        claims = json.loads(_unb64(body))
    except ValueError as e:
        raise AuthError("malformed claims") from e
    now = time.time()
    if claims.get("aud") != audience:
        raise AuthError("wrong audience")
    if claims.get("iss") not in allowed_issuers:
        raise AuthError("caller not allowed")
    if not isinstance(claims.get("exp"), int) or claims["exp"] + leeway < now:
        raise AuthError("token expired")
    if not isinstance(claims.get("iat"), int) or claims["iat"] - leeway > now:
        raise AuthError("token issued in the future")
    return claims
