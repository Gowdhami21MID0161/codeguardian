"""Phase 7 checkpoint: scan twice -> second report marks old findings "existing"; a finding marked false
positive (through the feedback API) disappears from the main list; the checkpointer saves and resumes.

    # offline (in-memory store, no LLM):
    .\\.venv\\Scripts\\python.exe -m memory.demo --backend memory --no-llm
    # live (Cosmos DB containers + az login; add --no-llm to skip Azure OpenAI):
    .\\.venv\\Scripts\\python.exe -m memory.demo --backend cosmos
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime

import httpx
from fastapi import FastAPI

from common.config import ROOT, get_settings
from common.fingerprint import fingerprint
from memory.api import build_router
from memory.store import MemoryStore, RunRecord
from memory.tables import open_tables
from memory.tracking import track
from services.report_agent.report import ReportGenerator
from services.report_validator_agent.loop import build_validated_report
from services.report_validator_agent.validator import ReportValidator
from services.scanner_agent.agent import ScannerAgent
from services.scanner_agent.schemas import FileReview
from services.scanner_agent.toolbox import LocalToolbox, read_lines
from services.validator_agent.validator import CodeValidator


class _NoLlm:
    async def review(self, path, prompt):
        return FileReview(findings=[]), {}


async def scan_once(tb, store: MemoryStore, repo_id: str, workspace: str, use_llm: bool):
    s = get_settings()
    started = datetime.now(UTC)
    scan = await ScannerAgent(tb, s, None if use_llm else _NoLlm()).scan(workspace)
    validation = await CodeValidator(tb, s, feedback=store, use_llm=use_llm).validate(
        repo_id, scan.findings, workspace=workspace
    )
    previous = await store.last_run(repo_id, exclude=scan.scan_id)
    history = track(validation.findings, previous, {x.fingerprint for x in validation.suppressed})

    async def lines_of(path):
        try:
            return await read_lines(tb, workspace, path)
        except Exception:
            return None

    outcome = await build_validated_report(
        scan.scan_id, validation, ReportGenerator(use_llm=use_llm), ReportValidator(s, use_llm=use_llm),
        lines_of, history=history,
    )  # fmt: skip
    print(f"  scan {len(scan.findings)} -> validated {len(validation.findings)} "
          f"(rejected {len(validation.rejected)}, suppressed {len(validation.suppressed)}) -> report "
          f"{len(outcome.report.findings)} [{outcome.status}]")  # fmt: skip
    for r in validation.rejected[:3]:
        print(f"    rejected: {r.finding.file_path}:{r.finding.start_line} {r.reason[:100]}")
    run = RunRecord(id=scan.scan_id, repo=repo_id, status="approved" if outcome.approved else "failed",
                    started_at=started, summary=outcome.report.summary.model_dump(),
                    suppressed=len(validation.suppressed))  # fmt: skip
    await store.save_run(run, outcome.report.findings, history.status)
    return outcome.report


async def checkpointer_roundtrip(tables) -> bool:
    """Interrupt a tiny graph, then resume it from the stored checkpoint with a new saver instance."""
    from typing import TypedDict

    from langgraph.graph import END, START, StateGraph
    from langgraph.types import Command, interrupt

    from memory.checkpointer import DocCheckpointSaver

    class S(TypedDict):
        steps: list[str]

    def scan(state: S) -> S:
        return {"steps": [*state["steps"], "scan"]}

    def review(state: S) -> S:
        answer = interrupt("approve override?")
        return {"steps": [*state["steps"], f"review:{answer}"]}

    g = StateGraph(S)
    g.add_node("scan", scan)
    g.add_node("review", review)
    g.add_edge(START, "scan")
    g.add_edge("scan", "review")
    g.add_edge("review", END)
    cfg = {"configurable": {"thread_id": f"demo-{datetime.now(UTC):%H%M%S%f}"}}
    await g.compile(checkpointer=DocCheckpointSaver(tables["checkpoints"])).ainvoke({"steps": []}, cfg)
    resumed = await g.compile(checkpointer=DocCheckpointSaver(tables["checkpoints"])).ainvoke(
        Command(resume="yes"), cfg
    )
    return resumed["steps"] == ["scan", "review:yes"]


async def main(backend: str, use_llm: bool) -> int:
    s = get_settings().model_copy(update={"repo_allow_local": True})
    tables = open_tables(backend, s)
    store = MemoryStore(tables)
    repo_id = f"demo/seeded-{datetime.now(UTC):%Y%m%d%H%M%S}"
    tb = LocalToolbox(s)
    await tb.clone_repo(str(ROOT / "evaluation" / "seeded_repo"), "main", "memdemo")

    r1 = await scan_once(tb, store, repo_id, "memdemo", use_llm)
    print(f"run 1 {r1.scan_id}: {len(r1.findings)} findings, "
          f"{sum(v == 'new' for v in r1.status.values())} new")  # fmt: skip

    # a reviewer marks one finding as a false positive through the API
    target = next((f for f in r1.findings if (f.rule_id or "").startswith("ruff:PLW1510")), r1.findings[-1])
    fp = fingerprint(target)
    app = FastAPI()
    app.include_router(build_router(lambda: store))
    owner, name = repo_id.split("/")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://memory") as client:
        resp = await client.post(
            f"/repos/{owner}/{name}/feedback",
            json={"fingerprint": fp, "kind": "false_positive", "reason": "check=False is intended here"},
            headers={"X-User": "reviewer1"},
        )
    print(
        f"feedback API: {resp.status_code} - marked "
        f"{target.file_path}:{target.start_line} {target.title[:50]}"
    )

    r2 = await scan_once(tb, store, repo_id, "memdemo", use_llm)
    statuses = list(r2.status.values())
    print(f"run 2 {r2.scan_id}: {len(r2.findings)} findings, {statuses.count('existing')} existing, "
          f"{statuses.count('new')} new, {len(r2.fixed)} fixed, {len(r2.suppressed)} suppressed")  # fmt: skip

    checks = {
        "feedback accepted (201)": resp.status_code == 201,
        "run 1: every finding new": r1.status and set(r1.status.values()) == {"new"},
        "run 2: old findings marked existing": statuses and set(statuses) == {"existing"},
        "run 2: baseline is run 1": r2.baseline_scan_id == r1.scan_id,
        "false positive gone from main list": fp not in {fingerprint(f) for f in r2.findings},
        "false positive listed as suppressed": any(x.id == target.id for x in r2.suppressed),
        "suppressed finding not counted as fixed": not r2.fixed,
        "runs stored": len(await store.list_runs(repo_id)) == 2,
        "checkpointer interrupt + resume": await checkpointer_roundtrip(tables),
    }
    for name_, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name_}")
    ok = all(checks.values())
    print(f"\nPhase 7 checkpoint {'PASSED' if ok else 'FAILED'} ({backend} backend)")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", choices=["memory", "cosmos"], default="memory")
    ap.add_argument("--no-llm", action="store_true")
    a = ap.parse_args()
    sys.exit(asyncio.run(main(a.backend, not a.no_llm)))
