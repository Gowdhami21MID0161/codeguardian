"""Orchestrator API.

    POST /scans                      start a scan (202 + scan id); the graph runs in the background
    GET  /scans/{scan_id}            progress / result, read from the checkpointed graph state
    GET  /scans/{scan_id}/report     the approved report (?format=md for Markdown)
    POST /scans/{scan_id}/override   reviewer decision for a blocked PR (resumes the human_review interrupt)
    /repos/{owner}/{name}/...        feedback + run history (memory.api)
    GET  /health

Run locally:  .\\.venv\\Scripts\\python.exe -m uvicorn services.orchestrator.app:app --port 8000
No `from __future__ import annotations`: FastAPI must resolve the Annotated dependencies.
"""

import asyncio
import contextlib
import re
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncIterator
from pathlib import Path as FsPath
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.responses import PlainTextResponse
from langgraph.types import Command
from pydantic import BaseModel, Field, field_validator

from common.config import Settings, get_settings
from common.logging import get_logger, scan_context
from common.telemetry import record_scan
from common.telemetry import setup as setup_telemetry
from memory.api import build_router, current_user
from memory.checkpointer import DocCheckpointSaver
from memory.store import MemoryStore
from memory.tables import open_tables
from services.orchestrator.graph import Deps, build_graph, initial_state
from services.orchestrator.sinks import make_sink
from services.orchestrator.webhook import build_webhook_router
from services.pr_gate_agent.github import direct_github, open_github
from services.report_agent.report import Report, render_markdown
from services.scanner_agent.toolbox import open_toolbox

log = get_logger("orchestrator.api")
SCAN_ID = r"^scan-[0-9a-f]{12}$"
GITHUB_URL = re.compile(r"^https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100}?)(\.git)?/?$")
LOCAL_URL = re.compile(r"^local:([A-Za-z0-9_-]{1,64})$")
REL_PATH = re.compile(r"^(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9_./-]{1,300}$")


class ScanRequest(BaseModel):
    repo_url: str = Field(description="https://github.com/<owner>/<repo>, or local:<folder> in dev")
    ref: str = Field(default="main", pattern=r"^[A-Za-z0-9._/-]{1,200}$")
    mode: Literal["full", "pr"] = "full"
    changed_files: list[str] | None = Field(default=None, max_length=1000)
    debug_corrupt_report: Literal["once", "always"] | None = None

    @field_validator("changed_files")
    @classmethod
    def _paths(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and not all(REL_PATH.match(p) for p in v):
            raise ValueError("changed_files must be relative paths inside the repository")
        return v


class OverrideRequest(BaseModel):
    approve: bool
    reason: str = Field(min_length=10, max_length=1000)


class Orchestrator:
    def __init__(self, settings: Settings, deps: Deps, checkpointer):
        self.s = settings
        self.deps = deps
        self.graph = build_graph(deps).compile(checkpointer=checkpointer)
        self.tasks: dict[str, asyncio.Task] = {}
        self.sem = asyncio.Semaphore(settings.max_concurrent_scans)
        self.deliveries: OrderedDict[str, str] = OrderedDict()  # GitHub delivery id -> scan id
        self.pr_heads: OrderedDict[str, str] = OrderedDict()  # owner/repo#n@sha -> scan id

    def config(self, scan_id: str) -> dict:
        return {"configurable": {"thread_id": scan_id}}

    def resolve(self, repo_url: str) -> tuple[str, str]:
        """(repository identity, URL to clone). Enforces the owner allow-list."""
        if m := GITHUB_URL.match(repo_url):
            owner, name = m.group(1), m.group(2)
            allowed = {o.strip().lower() for o in self.s.repo_allowed_owners.split(",") if o.strip()}
            if allowed and owner.lower() not in allowed:
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN, f"owner {owner!r} is not on REPO_ALLOWED_OWNERS"
                )
            return f"{owner}/{name}", f"https://github.com/{owner}/{name}.git"
        if (m := LOCAL_URL.match(repo_url)) and self.s.repo_allow_local:
            return f"local/{m.group(1)}", str((FsPath(self.s.repo_local_source_root) / m.group(1)).resolve())
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "repo_url must be https://github.com/<owner>/<repo>"
        )

    async def start(self, req: ScanRequest) -> str:
        if req.debug_corrupt_report and not self.s.allow_debug_hooks:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "debug hooks are disabled (ALLOW_DEBUG_HOOKS)")
        if req.mode == "full" and req.changed_files:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "changed_files is only for mode=pr")
        repo, url = self.resolve(req.repo_url)
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        state = initial_state(
            scan_id, repo, url, req.ref, req.mode, self.s, req.changed_files, req.debug_corrupt_report
        )
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, state), name=scan_id)
        log.info("scan accepted", extra={"scan_id": scan_id, "repo": repo, "mode": req.mode})
        return scan_id

    async def start_pr(
        self, owner: str, name: str, number: int, head_sha: str, *, delivery: str | None = None
    ) -> tuple[str, bool]:
        """Scan a PR head commit -> (scan_id, duplicate). Idempotent per delivery id and per head SHA."""
        if delivery and delivery in self.deliveries:
            return self.deliveries[delivery], True
        try:
            repo, url = self.resolve(f"https://github.com/{owner}/{name}")
        except HTTPException as e:
            raise PermissionError(str(e.detail)) from e
        key = f"{repo}#{number}@{head_sha}"
        if key in self.pr_heads:
            return self.pr_heads[key], True
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        state = initial_state(scan_id, repo, url, head_sha, "pr", self.s, None)
        state["github"] = {"owner": owner, "repo": name, "number": number, "head_sha": head_sha}
        for cache, k in ((self.deliveries, delivery), (self.pr_heads, key)):
            if k:
                cache[k] = scan_id
                while len(cache) > 2000:
                    cache.popitem(last=False)
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, state), name=scan_id)
        log.info("PR scan accepted", extra={"scan_id": scan_id, "repo": repo, "pr": number, "sha": head_sha})
        return scan_id, False

    async def _run(self, scan_id: str, state: dict) -> None:
        async with self.sem:
            t0 = time.monotonic()
            try:
                # the graph enforces the budget per node; this is the backstop for anything that hangs
                await asyncio.wait_for(
                    self.graph.ainvoke(state, self.config(scan_id)), self.s.run_timeout_seconds + 60
                )
            except Exception as e:
                log.exception("scan crashed", extra={"scan_id": scan_id})
                await self._record_crash(scan_id, state, f"{type(e).__name__}: {e}"[:300])
            await self._metrics(scan_id, time.monotonic() - t0)

    async def _metrics(self, scan_id: str, duration_s: float) -> None:
        """Phase 13: one metrics record per finished scan; never affects the scan result."""
        try:
            snap = await self.graph.aget_state(self.config(scan_id))
            with scan_context(scan_id):
                record_scan(dict(snap.values or {}), duration_s)
        except Exception:
            log.warning("could not record scan metrics", extra={"scan_id": scan_id})

    async def _record_crash(self, scan_id: str, state: dict, error: str) -> None:
        """The graph could not reach its fail node: store a failed run so nothing looks approved."""
        from datetime import datetime

        from memory.store import RunRecord

        with contextlib.suppress(Exception):
            await self.deps.store.save_run(
                RunRecord(
                    id=scan_id,
                    repo=state["repo"],
                    ref=state.get("ref"),
                    mode=state["mode"],
                    status="failed",
                    started_at=datetime.fromisoformat(state["started_at"]),
                    errors=[error],
                    decision="block" if state["mode"] == "pr" else None,
                ),
                [],
            )
        with contextlib.suppress(Exception):
            await self.deps.toolbox.remove_repo(scan_id)

    async def snapshot(self, scan_id: str) -> dict:
        snap = await self.graph.aget_state(self.config(scan_id))
        task = self.tasks.get(scan_id)
        if not snap.values and task is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        v = snap.values or {}
        waiting = "human_review" in (snap.next or ())
        if waiting:
            run_state = "awaiting_review"
        elif task is not None and not task.done():
            run_state = "running" if v else "queued"
        else:
            run_state = v.get("status") or ("failed" if task and task.done() else "unknown")
            if task is not None and task.done() and v.get("status") in (None, "running"):
                run_state = "failed"  # crashed outside the graph; stored as failed by _record_crash
        draft = v.get("report_draft") or {}
        return {
            "scan_id": scan_id,
            "repo": v.get("repo"),
            "mode": v.get("mode"),
            "status": run_state,
            "report_status": v.get("report_status"),
            "report_attempts": len(v.get("verdicts") or []),
            "verdicts": v.get("verdicts") or [],
            "decision": v.get("decision"),
            "report_url": v.get("report_url"),
            "summary": draft.get("summary") if v.get("report_status") == "approved" else None,
            "errors": v.get("errors") or [],
            "next": list(snap.next or ()),
            "hops": v.get("hops") or [],
            "github": v.get("github"),
            "github_result": v.get("github_result"),
            "neighbours": v.get("neighbours") or [],
        }

    async def report(self, scan_id: str) -> Report:
        v = (await self.graph.aget_state(self.config(scan_id))).values
        if not v:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        if v.get("report_status") != "approved":
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"no approved report (status {v.get('report_status')})"
            )
        return Report.model_validate(v["report_draft"])

    async def override(self, scan_id: str, body: OverrideRequest, user: str) -> dict:
        snap = await self.graph.aget_state(self.config(scan_id))
        if "human_review" not in (snap.next or ()):
            raise HTTPException(status.HTTP_409_CONFLICT, "scan is not waiting for a review decision")
        await self.graph.ainvoke(
            Command(resume={"approve": body.approve, "user": user, "reason": body.reason}),
            self.config(scan_id),
        )
        return await self.snapshot(scan_id)


def create_app(settings: Settings | None = None, make_deps=None) -> FastAPI:
    """`make_deps(settings, toolbox, store) -> Deps` lets tests inject fakes."""
    settings = settings or get_settings()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        setup_telemetry("orchestrator")
        if settings.use_llm and settings.agent_transport == "local":
            await asyncio.to_thread(_warm_up)  # heavy first imports off the event loop, before traffic
        tables = await asyncio.to_thread(open_tables, settings.memory_backend, settings)
        store = MemoryStore(tables)
        async with (
            open_toolbox(settings, use_mcp=settings.use_mcp) as tb,
            open_github(settings, read_only=True) as gh,
        ):
            deps = (make_deps or _default_deps)(settings, tb, store)
            if deps.github is None:
                deps.github = gh  # read-only: PR files; check runs and reviews go through the PR Gate
            app.state.orch = Orchestrator(settings, deps, DocCheckpointSaver(tables["checkpoints"]))
            app.state.store = store
            try:
                yield
            finally:
                for t in app.state.orch.tasks.values():
                    t.cancel()
                await deps.agents.aclose()

    app = FastAPI(title="CodeGuardian AI Orchestrator", version="0.10.0", lifespan=lifespan)
    app.include_router(build_router(lambda: app.state.store))
    app.include_router(build_webhook_router(lambda: app.state.orch, settings))

    def orch(request: Request) -> Orchestrator:
        return request.app.state.orch

    Orch = Annotated[Orchestrator, Depends(orch)]
    ScanId = Annotated[str, Path(pattern=SCAN_ID)]
    User = Annotated[str, Depends(current_user)]

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.post("/scans", status_code=status.HTTP_202_ACCEPTED)
    async def start_scan(req: ScanRequest, o: Orch, user: User) -> dict:
        scan_id = await o.start(req)
        return {
            "scan_id": scan_id,
            "status": "queued",
            "status_url": f"/scans/{scan_id}",
            "requested_by": user,
        }

    @app.get("/scans/{scan_id}")
    async def get_scan(scan_id: ScanId, o: Orch, user: User) -> dict:
        return await o.snapshot(scan_id)

    @app.get("/scans/{scan_id}/report", response_model=None)
    async def get_report(scan_id: ScanId, o: Orch, user: User, format: Literal["json", "md"] = Query("json")):
        report = await o.report(scan_id)
        return (
            PlainTextResponse(render_markdown(report), media_type="text/markdown")
            if format == "md"
            else report
        )

    @app.post("/github/{owner}/{repo}/pulls/{number}/scan", status_code=status.HTTP_202_ACCEPTED)
    async def scan_pull_request(
        owner: Annotated[str, Path(pattern=r"^[A-Za-z0-9_.-]{1,100}$")],
        repo: Annotated[str, Path(pattern=r"^[A-Za-z0-9_.-]{1,100}$")],
        number: Annotated[int, Path(ge=1)],
        o: Orch,
        user: User,
    ) -> dict:
        """Same as the webhook, triggered by a user (when GitHub cannot reach this service, e.g. locally)."""
        try:
            pr = await o.deps.github.get_pr(owner, repo, number)
        except Exception as e:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"could not read the PR: {e}"[:300]) from e
        try:
            scan_id, duplicate = await o.start_pr(owner, repo, number, pr["head_sha"])
        except PermissionError as e:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(e)) from e
        return {"scan_id": scan_id, "duplicate": duplicate, "head_sha": pr["head_sha"], "requested_by": user}

    @app.post("/scans/{scan_id}/override")
    async def override(scan_id: ScanId, body: OverrideRequest, o: Orch, user: User) -> dict:
        return await o.override(scan_id, body, user)

    return app


def _warm_up() -> None:
    """Import the LLM stack once at startup (~2.5 s on first use) instead of inside a running scan."""
    import langchain.agents  # noqa: F401
    import langchain_openai  # noqa: F401

    import rag.tool  # noqa: F401
    from services.scanner_agent.agent import known_cwes

    known_cwes()


def _default_deps(settings: Settings, tb, store: MemoryStore) -> Deps:
    agents = None
    if settings.agent_transport == "a2a":
        from services.agents import A2AAgents

        agents = A2AAgents(settings)  # agents are separate services (Phase 9)
    elif settings.agent_transport != "local":
        raise RuntimeError(f"AGENT_TRANSPORT must be local or a2a, not {settings.agent_transport!r}")
    return Deps(
        settings=settings,
        toolbox=tb,
        store=store,
        sink=make_sink(settings),
        use_llm=settings.use_llm,
        agents=agents,
        # in-process transport only: the PR Gate runs inside this process and needs its write scope
        github_writer=direct_github(settings, read_only=False) if agents is None else None,
    )


app = create_app()
