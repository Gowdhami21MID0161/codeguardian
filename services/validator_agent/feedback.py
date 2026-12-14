"""Feedback memory interface. Phase 6 ships an in-memory store; Phase 7 adds the Cosmos DB one."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, Field


class FeedbackKind(StrEnum):
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"


SUPPRESSING = {FeedbackKind.FALSE_POSITIVE, FeedbackKind.ACCEPTED_RISK}


class FeedbackEntry(BaseModel):
    repo: str
    fingerprint: str
    kind: FeedbackKind
    user: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FeedbackStore(Protocol):
    async def suppressions(self, repo: str) -> dict[str, FeedbackEntry]:
        """fingerprint -> entry, for feedback that removes a finding from the main list."""
        ...


class InMemoryFeedbackStore:
    def __init__(self, entries: list[FeedbackEntry] | None = None):
        self.entries = list(entries or [])

    async def add(self, entry: FeedbackEntry) -> None:
        self.entries.append(entry)

    async def suppressions(self, repo: str) -> dict[str, FeedbackEntry]:
        latest: dict[str, FeedbackEntry] = {}
        for e in sorted(self.entries, key=lambda e: e.created_at):
            if e.repo == repo:
                latest[e.fingerprint] = e  # newest feedback on a fingerprint wins
        return {fp: e for fp, e in latest.items() if e.kind in SUPPRESSING}
