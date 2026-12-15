"""Feedback + run-history API. The Orchestrator mounts this router (Phase 8).

No `from __future__ import annotations` here: FastAPI must resolve the Annotated dependency aliases.

    POST /repos/{owner}/{name}/feedback   {"fingerprint", "kind", "reason"}   -> 201
    GET  /repos/{owner}/{name}/feedback
    GET  /repos/{owner}/{name}/runs
    GET  /repos/{owner}/{name}/runs/{scan_id}

Who is calling comes from `current_user`, a dependency: a bearer API key from API_KEYS (Key Vault in
Azure, Phase 12), or the X-User header for local development only (refused when REQUIRE_API_AUTH=true).
"""

import hmac
import re
from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Path, status
from pydantic import BaseModel, Field, field_validator

from memory.store import MemoryStore, RunRecord
from services.validator_agent.feedback import FeedbackEntry, FeedbackKind

REPO_PART = r"^[A-Za-z0-9_.-]{1,100}$"
FP_RE = re.compile(r"^[0-9a-f]{24}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,100}$")


class FeedbackIn(BaseModel):
    fingerprint: str
    kind: FeedbackKind
    reason: str = Field(min_length=3, max_length=1000)

    @field_validator("fingerprint")
    @classmethod
    def _fp(cls, v: str) -> str:
        if not FP_RE.match(v):
            raise ValueError("fingerprint must be 24 lowercase hex characters (from the report)")
        return v


def _api_users(raw: str) -> list[tuple[str, str]]:
    users = []
    for item in raw.split(","):
        user, _, token = item.strip().partition(":")
        if USER_RE.match(user) and len(token) >= 24:
            users.append((user, token))
    return users


async def current_user(
    authorization: Annotated[str | None, Header()] = None,
    x_user: Annotated[str | None, Header()] = None,
) -> str:
    """The caller. With API_KEYS configured: the user whose bearer token matches (constant-time compare).
    X-User is a dev-only fallback and is refused when REQUIRE_API_AUTH is set (the deployed orchestrator)."""
    from common.config import get_settings

    s = get_settings()
    if s.api_keys:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() == "bearer" and token:
            for user, expected in _api_users(s.api_keys.get_secret_value()):
                if hmac.compare_digest(token.encode(), expected.encode()):
                    return user
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "valid API key required",
                            headers={"WWW-Authenticate": "Bearer"})  # fmt: skip
    if s.require_api_auth:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API authentication is required but not configured")
    if not x_user or not USER_RE.match(x_user):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "caller identity required")
    return x_user


Owner = Annotated[str, Path(pattern=REPO_PART)]
Name = Annotated[str, Path(pattern=REPO_PART)]


def build_router(get_store: Callable[[], MemoryStore], user_dep=current_user) -> APIRouter:
    r = APIRouter(prefix="/repos/{owner}/{name}", tags=["memory"])

    def store() -> MemoryStore:
        return get_store()

    Store = Annotated[MemoryStore, Depends(store)]
    User = Annotated[str, Depends(user_dep)]

    @r.post("/feedback", status_code=status.HTTP_201_CREATED, response_model=FeedbackEntry)
    async def add_feedback(
        owner: Owner,
        name: Name,
        body: FeedbackIn,
        user: User,
        s: Store,
    ) -> FeedbackEntry:
        if not await s.history(f"{owner}/{name}", body.fingerprint):
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, "no finding with this fingerprint in this repository"
            )
        entry = FeedbackEntry(repo=f"{owner}/{name}", fingerprint=body.fingerprint, kind=body.kind, user=user,
                              reason=body.reason)  # fmt: skip
        return await s.add_feedback(entry)

    @r.get("/feedback", response_model=list[FeedbackEntry])
    async def list_feedback(owner: Owner, name: Name, s: Store) -> list[FeedbackEntry]:
        return await s.list_feedback(f"{owner}/{name}")

    @r.get("/runs", response_model=list[RunRecord])
    async def list_runs(owner: Owner, name: Name, s: Store) -> list[RunRecord]:
        return await s.list_runs(f"{owner}/{name}")

    @r.get("/runs/{scan_id}", response_model=RunRecord)
    async def get_run(
        owner: Owner, name: Name, scan_id: Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,64}$")],
        s: Store,
    ) -> RunRecord:  # fmt: skip
        run = await s.get_run(f"{owner}/{name}", scan_id)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
        return run

    return r
