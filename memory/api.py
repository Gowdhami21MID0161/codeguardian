"""Feedback + run-history API. The Orchestrator mounts this router (Phase 8).

No `from __future__ import annotations` here: FastAPI must resolve the Annotated dependency aliases.

    POST /repos/{owner}/{name}/feedback   {"fingerprint", "kind", "reason"}   -> 201
    GET  /repos/{owner}/{name}/feedback
    GET  /repos/{owner}/{name}/runs
    GET  /repos/{owner}/{name}/runs/{scan_id}

Who is calling comes from `current_user`, a dependency. Until Phase 9 adds real authentication it
reads the X-User header, which is only acceptable for local development; Phase 9 replaces it with the
verified identity (Entra ID token / GitHub login) and the router code does not change.
"""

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


async def current_user(x_user: Annotated[str | None, Header()] = None) -> str:
    """Dev-only identity. Replaced in Phase 9 by the authenticated caller."""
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
