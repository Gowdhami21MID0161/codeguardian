"""MemoryStore: runs, findings and feedback (Cosmos containers partitioned by repository).

Implements services.validator_agent.feedback.FeedbackStore, so the Code Validator can suppress
fingerprints people marked as false positive / accepted risk.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from common.fingerprint import fingerprint
from common.logging import get_logger
from common.models import Finding
from memory.tables import MAX_DOC_BYTES, DocTable, StoreUnavailable
from services.validator_agent.feedback import SUPPRESSING, FeedbackEntry

log = get_logger("memory")
FindingStatus = Literal["new", "existing"]


class SeenFinding(BaseModel):
    """What a run remembers about each finding, keyed by fingerprint (for new / existing / fixed)."""

    id: str
    title: str
    file_path: str
    start_line: int
    severity: str
    category: str


class RunRecord(BaseModel):
    id: str  # scan_id
    repo: str
    ref: str | None = None
    mode: Literal["full", "pr"] = "full"
    status: str  # approved | failed | blocked | ...
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    summary: dict = Field(default_factory=dict)
    seen: dict[str, SeenFinding] = Field(default_factory=dict)  # fingerprint -> finding
    suppressed: int = 0
    report_url: str | None = None
    decision: str | None = None  # PR gate decision
    override: dict | None = None  # {user, reason, at} when a reviewer overrode a block (rule 3)
    errors: list[str] = Field(default_factory=list)


def _doc_id(*parts: str) -> str:
    """Cosmos ids may not contain / \\ ? #; hash composite keys."""
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:40]


class MemoryStore:
    def __init__(self, tables: dict[str, DocTable]):
        missing = {"runs", "findings", "feedback"} - set(tables)
        if missing:
            raise StoreUnavailable(f"memory tables missing: {sorted(missing)}")
        self.runs, self.findings, self.feedback = tables["runs"], tables["findings"], tables["feedback"]

    # ------------------------------------------------------------------ feedback
    async def add_feedback(self, entry: FeedbackEntry) -> FeedbackEntry:
        doc = {
            "id": _doc_id(entry.repo, entry.fingerprint, entry.created_at.isoformat()),
            "type": "feedback",
            **entry.model_dump(mode="json"),
        }
        await asyncio.to_thread(self.feedback.upsert, doc)
        log.info("feedback stored", extra={"repo": entry.repo, "kind": entry.kind, "user": entry.user})
        return entry

    async def list_feedback(self, repo: str) -> list[FeedbackEntry]:
        docs = await asyncio.to_thread(self.feedback.query, repo, {"type": "feedback"}, "created_at", True)
        return [FeedbackEntry.model_validate(d) for d in docs]

    async def suppressions(self, repo: str) -> dict[str, FeedbackEntry]:
        latest: dict[str, FeedbackEntry] = {}
        for e in sorted(await self.list_feedback(repo), key=lambda e: e.created_at):
            latest[e.fingerprint] = e  # newest decision on a fingerprint wins
        return {fp: e for fp, e in latest.items() if e.kind in SUPPRESSING}

    # ------------------------------------------------------------------ runs + findings
    async def last_run(
        self, repo: str, *, exclude: str | None = None, mode: str = "full"
    ) -> RunRecord | None:
        """Most recent completed run of the same mode (the baseline for new / existing / fixed)."""
        docs = await asyncio.to_thread(
            self.runs.query, repo, {"type": "run", "mode": mode}, "finished_at", True, 5
        )
        for d in docs:
            if d["id"] != exclude and d.get("status") in ("approved", "blocked", "passed"):
                return RunRecord.model_validate(d)
        return None

    async def get_run(self, repo: str, scan_id: str) -> RunRecord | None:
        d = await asyncio.to_thread(self.runs.get, repo, scan_id)
        return RunRecord.model_validate(d) if d else None

    async def list_runs(self, repo: str, limit: int = 20) -> list[RunRecord]:
        docs = await asyncio.to_thread(self.runs.query, repo, {"type": "run"}, "finished_at", True, limit)
        return [RunRecord.model_validate(d) for d in docs]

    async def save_run(
        self, run: RunRecord, findings: list[Finding], status: dict[str, FindingStatus] | None = None
    ) -> RunRecord:
        run.seen = {
            fingerprint(f): SeenFinding(id=f.id, title=f.title[:200], file_path=f.file_path,
                                        start_line=f.start_line, severity=f.severity.value,
                                        category=f.category.value)
            for f in findings
        }  # fmt: skip
        doc = {"type": "run", **run.model_dump(mode="json")}
        if len(json.dumps(doc)) > MAX_DOC_BYTES:
            raise StoreUnavailable(f"run document for {run.id} exceeds the Cosmos item limit")
        for f in findings:
            fp = fingerprint(f)
            await asyncio.to_thread(
                self.findings.upsert,
                {
                    "id": _doc_id(run.id, f.id),
                    "type": "finding",
                    "repo": run.repo,
                    "scan_id": run.id,
                    "fingerprint": fp,
                    "status": (status or {}).get(f.id, "new"),
                    "severity": f.severity.value,
                    "category": f.category.value,
                    "finding": f.model_dump(mode="json"),
                    "recorded_at": run.finished_at.isoformat(),
                },
            )
        await asyncio.to_thread(self.runs.upsert, doc)  # run last: a run doc means its findings are stored
        log.info("run stored", extra={"repo": run.repo, "scan_id": run.id, "findings": len(findings)})
        return run

    async def update_run(self, repo: str, scan_id: str, **fields) -> RunRecord:
        """Change a stored run (e.g. gate decision after a reviewer override)."""
        doc = await asyncio.to_thread(self.runs.get, repo, scan_id)
        if doc is None:
            raise KeyError(f"run {scan_id} not found for {repo}")
        updated = RunRecord.model_validate({**doc, **fields})
        await asyncio.to_thread(self.runs.upsert, {"type": "run", **updated.model_dump(mode="json")})
        return updated

    async def run_findings(self, repo: str, scan_id: str) -> list[Finding]:
        docs = await asyncio.to_thread(self.findings.query, repo, {"type": "finding", "scan_id": scan_id})
        return [Finding.model_validate(d["finding"]) for d in docs]

    async def history(self, repo: str, fp: str) -> list[dict]:
        """Every run in which a fingerprint appeared (for "first seen" in reports and dashboards)."""
        docs = await asyncio.to_thread(self.findings.query, repo, {"type": "finding", "fingerprint": fp},
                                       "recorded_at")  # fmt: skip
        return [
            {"scan_id": d["scan_id"], "status": d["status"], "recorded_at": d["recorded_at"]} for d in docs
        ]
