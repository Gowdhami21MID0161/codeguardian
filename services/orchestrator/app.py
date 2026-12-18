"""Orchestrator API.

    POST /scans                      start a scan (202 + scan id); the graph runs in the background
    GET  /scans/{scan_id}            progress / result, read from the checkpointed graph state
    GET  /scans/{scan_id}/report     the approved report (?format=json|md|html|pdf)
    GET  /memory/similar             semantic memory: past confirmed findings similar to a text
    POST /scans/{scan_id}/override   reviewer decision for a blocked PR (resumes the human_review interrupt)
    POST /scans/upload               upload a .zip of source code and scan it (UPLOAD_ENABLED)
    GET  /ui                         web app: dashboard, new scan (zip / repo / PR / samples), result, report
    GET  /samples, POST /scans/sample/{name}, GET /samples/{name}.zip    demo projects (UPLOAD_ENABLED)
    GET  /scans/{scan_id}/report/link   short-lived signed URL, so a browser can open / download natively
    /repos/{owner}/{name}/...        feedback + run history (memory.api)
    GET  /health

Run locally:  .\\.venv\\Scripts\\python.exe -m uvicorn services.orchestrator.app:app --port 8000
No `from __future__ import annotations`: FastAPI must resolve the Annotated dependencies.
"""

import asyncio
import contextlib
import hashlib
import hmac
import io
import json
import re
import secrets
import shutil
import time
import uuid
import zipfile
from collections import OrderedDict
from collections.abc import AsyncIterator
from pathlib import Path as FsPath
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, File, HTTPException, Path, Query, Request, UploadFile, status
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from langgraph.types import Command
from pydantic import BaseModel, Field, field_validator

from common.config import Settings, get_settings
from common.logging import get_logger, mask_secrets, scan_context
from common.telemetry import instrument_app, prometheus_metrics_app, record_scan, tracer
from common.telemetry import setup as setup_telemetry
from common.uploads import SKIP_PARTS, UploadRejected, extract_zip
from memory.api import build_router, current_user
from memory.checkpointer import DocCheckpointSaver
from memory.semantic import make_semantic
from memory.store import MemoryStore
from memory.tables import open_tables
from services.orchestrator.graph import Deps, build_graph, initial_state, report_context
from services.orchestrator.sinks import make_sink
from services.orchestrator.webhook import build_webhook_router
from services.pr_gate_agent.github import direct_github, open_github
from services.pr_gate_agent.policy import decide
from services.report_agent.render import render
from services.report_agent.report import Report
from services.scanner_agent.toolbox import open_toolbox

log = get_logger("orchestrator.api")
SCAN_ID = r"^scan-[0-9a-f]{12}$"
GITHUB_URL = re.compile(r"^https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100}?)(\.git)?/?$")
LOCAL_URL = re.compile(r"^local:([A-Za-z0-9_-]{1,64})$")
UPLOAD_URL = re.compile(r"^upload:(up-[0-9a-f]{12})$")
STATIC = FsPath(__file__).parent / "static"
SAMPLE_NAME = r"^[a-z0-9-]{1,40}$"
SEEDED_SAMPLE = {
    "title": "Seeded demo app (32 known defects)",
    "expected": "block",
    "about": "The project's evaluation repo: a small app seeded with 32 known defects (ground truth in "
    "evaluation/ground_truth.csv) across vulnerabilities, bugs, errors and code smells.",
    "look_for": ["SQL injection, command injection, path traversal", "Hard-coded secrets and weak crypto",
                 "Vulnerable dependency (PyYAML)", "Bugs and code smells (minor findings)"],
}  # fmt: skip
LINK_TTL = 600  # seconds a signed report link stays valid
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
        if (m := UPLOAD_URL.match(repo_url)) and self.s.upload_enabled:
            folder = (FsPath(self.s.upload_root) / m.group(1)).resolve()
            if not folder.is_dir():
                raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown upload")
            return f"upload/{m.group(1)}", str(folder)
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
            # one trace per scan: graph nodes, A2A calls and MCP calls below are its spans
            with tracer.start_as_current_span("scan", attributes={"scan.id": scan_id}):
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
            values = dict(snap.values or {})
            if not values.get("decision"):  # full scan: count the decision the gate would make (UI preview)
                preview = _gate_preview(values, values.get("status") or "failed")
                if preview:
                    values["decision"] = {"decision": preview.get("decision")}
            with scan_context(scan_id):
                record_scan(values, duration_s)
                _log_outcome(values, duration_s)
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
            elif task is None and v.get("status") in (None, "running") and v.get("deadline"):
                # No task in this process: the orchestrator that ran it restarted (deploy, crash). Once the
                # scan's time budget is over it can never finish -> report it failed (fail closed).
                if time.time() > float(v["deadline"]) + 60:
                    run_state = "failed"
                    v = {**v, "errors": [*(v.get("errors") or []), "interrupted: the orchestrator restarted"]}
        draft = v.get("report_draft") or {}
        return {
            "gate_preview": _gate_preview(v, run_state),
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
            "pipeline": _pipeline(v),
        }

    async def report(self, scan_id: str) -> Report:
        return (await self.report_with_state(scan_id))[0]

    async def report_with_state(self, scan_id: str) -> tuple[Report, dict]:
        v = (await self.graph.aget_state(self.config(scan_id))).values
        if not v:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        if v.get("report_status") != "approved":
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"no approved report (status {v.get('report_status')})"
            )
        return Report.model_validate(v["report_draft"]), dict(v)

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
        setup_telemetry("orchestrator", prometheus=settings.prometheus_metrics)
        if settings.use_llm and settings.agent_transport == "local":
            await asyncio.to_thread(_warm_up)  # heavy first imports off the event loop, before traffic
        tables = await asyncio.to_thread(open_tables, settings.memory_backend, settings)
        store = MemoryStore(tables)
        async with (
            open_toolbox(settings, use_mcp=settings.use_mcp) as tb,
            open_github(settings, read_only=True) as gh,
        ):
            deps = (make_deps or _default_deps)(settings, tb, store)
            if deps.semantic is None and settings.semantic_memory != "off":
                try:
                    deps.semantic = await asyncio.to_thread(make_semantic, settings)
                except Exception as e:  # advisory feature: the gate works without it
                    log.warning("semantic memory disabled", extra={"error": str(e)[:200]})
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
    instrument_app(app)  # request spans when tracing is on
    app.include_router(build_router(lambda: app.state.store))
    app.include_router(build_webhook_router(lambda: app.state.orch, settings))

    def orch(request: Request) -> Orchestrator:
        return request.app.state.orch

    Orch = Annotated[Orchestrator, Depends(orch)]
    ScanId = Annotated[str, Path(pattern=SCAN_ID)]
    User = Annotated[str, Depends(current_user)]

    if settings.prometheus_metrics:
        # Scraped by Prometheus on the compose network. Counts only (no code, paths or secrets); keep it
        # off where the orchestrator is public (Container Apps uses Azure Monitor instead).
        app.mount("/metrics", prometheus_metrics_app())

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

    @app.post("/scans/upload", status_code=status.HTTP_202_ACCEPTED)
    async def upload_scan(o: Orch, user: User, file: Annotated[UploadFile, File()]) -> dict:
        """Upload a .zip of source code; it is extracted with limits (never executed) and fully scanned."""
        if not settings.upload_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "uploads are disabled (UPLOAD_ENABLED)")
        data = await file.read(settings.max_upload_bytes + 1)
        try:
            upload_id, files = await asyncio.to_thread(extract_zip, data, settings)
        except UploadRejected as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
        scan_id = await o.start(ScanRequest(repo_url=f"upload:{upload_id}"))
        return {"scan_id": scan_id, "upload_id": upload_id, "files": files, "requested_by": user}

    @app.get("/ui", include_in_schema=False)
    async def ui() -> FileResponse:
        return FileResponse(
            STATIC / "index.html", media_type="text/html", headers={"Cache-Control": "no-store"}
        )

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/ui")

    # ---- demo samples (dev / demo only: same switch as uploads) ------------------------------------
    def sample_dir(name: str) -> FsPath:
        if not settings.upload_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "samples are disabled (UPLOAD_ENABLED)")
        if name == "seeded-app":
            d = FsPath(settings.samples_root).parent / "seeded_repo"
        else:
            d = FsPath(settings.samples_root) / name
        if not d.is_dir() or (name != "seeded-app" and not (d / "sample.json").is_file()):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown sample")
        return d

    def sample_files(d: FsPath) -> list[FsPath]:
        return [f for f in sorted(d.rglob("*")) if f.is_file() and f.name != "sample.json"
                and not set(f.relative_to(d).parts) & SKIP_PARTS]  # fmt: skip

    @app.get("/samples")
    async def list_samples(user: User) -> dict:
        if not settings.upload_enabled:
            return {"samples": [], "enabled": False}
        out = [{"name": "seeded-app", **SEEDED_SAMPLE}]
        root_dir = FsPath(settings.samples_root)
        for meta in sorted(root_dir.glob("*/sample.json")) if root_dir.is_dir() else []:
            with contextlib.suppress(ValueError, OSError):
                out.append({"name": meta.parent.name, **json.loads(meta.read_text(encoding="utf-8"))})
        for s in out:
            with contextlib.suppress(HTTPException):
                s["files"] = len(sample_files(sample_dir(s["name"])))
        return {"samples": out, "enabled": True}

    @app.post("/scans/sample/{name}", status_code=status.HTTP_202_ACCEPTED)
    async def scan_sample(name: Annotated[str, Path(pattern=SAMPLE_NAME)], o: Orch, user: User) -> dict:
        """Copy a demo project into the upload area and scan it exactly like an uploaded .zip."""
        src = sample_dir(name)
        upload_id = f"up-{uuid.uuid4().hex[:12]}"
        dest = FsPath(settings.upload_root) / upload_id

        def copy() -> int:
            files = sample_files(src)
            for f in files:
                target = dest / f.relative_to(src)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, target)
            return len(files)

        files = await asyncio.to_thread(copy)
        scan_id = await o.start(ScanRequest(repo_url=f"upload:{upload_id}"))
        return {
            "scan_id": scan_id,
            "upload_id": upload_id,
            "files": files,
            "sample": name,
            "requested_by": user,
        }

    @app.get("/samples/{name}.zip", include_in_schema=False)
    async def sample_zip(name: Annotated[str, Path(pattern=SAMPLE_NAME)]) -> Response:
        """The sample as a .zip, to try the upload flow (fake demo code only; same switch as uploads)."""
        src = sample_dir(name)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for f in sample_files(src):
                z.write(f, f"{name}/{f.relative_to(src).as_posix()}")
        return Response(buf.getvalue(), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}.zip"'})  # fmt: skip

    # ---- signed report links: a plain URL the browser can open or download (no auth header needed) --
    link_key = secrets.token_bytes(32)  # per process: links die with the process and after LINK_TTL

    def sign(scan_id: str, fmt: str, exp: int) -> str:
        return hmac.new(link_key, f"{scan_id}|{fmt}|{exp}".encode(), hashlib.sha256).hexdigest()

    @app.get("/scans/{scan_id}/report/link")
    async def report_link(
        scan_id: ScanId, o: Orch, user: User, format: Literal["json", "md", "html", "pdf"] = Query("html")
    ) -> dict:
        await o.report_with_state(scan_id)  # 404 / 409 now, not when the link is opened
        exp = int(time.time()) + LINK_TTL
        q = f"exp={exp}&sig={sign(scan_id, format, exp)}"
        return {
            "view": f"/files/{scan_id}.{format}?{q}",
            "download": f"/files/{scan_id}.{format}?{q}&download=1",
        }

    @app.get("/files/{scan_id}.{fmt}", include_in_schema=False, response_model=None)
    async def report_file(
        scan_id: ScanId,
        fmt: Literal["json", "md", "html", "pdf"],
        o: Orch,
        exp: int,
        sig: Annotated[str, Query(pattern=r"^[0-9a-f]{64}$")],
        download: bool = False,
    ):
        if exp < time.time() or not hmac.compare_digest(sig, sign(scan_id, fmt, exp)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "link expired or invalid: open the report again")
        report, state = await o.report_with_state(scan_id)
        if fmt == "json":
            body: str | bytes = report.model_dump_json(indent=2)
        else:
            body = await asyncio.to_thread(render, report, fmt, report_context(state, settings, report))
        media = {"json": "application/json", "md": "text/markdown; charset=utf-8",
                 "html": "text/html; charset=utf-8", "pdf": "application/pdf"}[fmt]  # fmt: skip
        disp = "attachment" if download else "inline"
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'{disp}; filename="codeguardian-{scan_id}.{fmt}"',
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            # the HTML report is rendered from untrusted repository text (escaped): no scripts, no frames out
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
        })  # fmt: skip

    @app.get("/scans/{scan_id}")
    async def get_scan(scan_id: ScanId, o: Orch, user: User) -> dict:
        return await o.snapshot(scan_id)

    @app.get("/scans/{scan_id}/report", response_model=None)
    async def get_report(
        scan_id: ScanId, o: Orch, user: User, format: Literal["json", "md", "html", "pdf"] = Query("json")
    ):
        report, state = await o.report_with_state(scan_id)
        if format == "json":
            return report
        body = await asyncio.to_thread(render, report, format, report_context(state, settings, report))
        if format == "md":
            return PlainTextResponse(body, media_type="text/markdown")
        if format == "html":
            return HTMLResponse(body)
        return Response(
            body, media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.pdf"'},
        )  # fmt: skip

    @app.get("/memory/similar")
    async def similar_findings(
        o: Orch,
        user: User,
        q: Annotated[str, Query(min_length=3, max_length=2000)],
        repo: Annotated[str | None, Query(pattern=r"^[A-Za-z0-9_./-]{1,200}$")] = None,
        k: Annotated[int, Query(ge=1, le=20)] = 5,
    ) -> dict:
        """Semantic memory: past confirmed findings similar to `q` (advisory; never changes a decision)."""
        sem = o.deps.semantic
        if sem is None:
            return {"results": [], "backend": "off"}
        try:
            hits = await asyncio.to_thread(sem.similar, q, k, repo)
        except Exception as e:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"semantic memory unavailable: {e}"[:200]) from e
        return {"results": hits, "backend": settings.semantic_memory}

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


def _log_outcome(v: dict, duration_s: float) -> None:
    """One summary line per finished scan, so failures reach the logs (Kibana, Grafana) as ERROR/WARNING."""
    status = v.get("status") or "failed"
    errors = [mask_secrets(str(e))[:300] for e in (v.get("errors") or [])][:10]
    decision = (v.get("decision") or {}).get("decision")
    extra = {"status": status, "decision": decision, "errors": errors, "duration_s": round(duration_s, 1)}
    if status == "failed":
        reason = "; ".join(errors) or "no reason recorded"
        log.error("scan failed (fail closed): " + reason[:500], extra=extra)
    elif errors:
        log.warning("scan finished with errors: " + "; ".join(errors)[:500], extra=extra)
    else:
        log.info("scan finished", extra=extra)


def _pipeline(v: dict) -> dict:
    """Numbers per stage for the UI's workflow view (counts only: no code or finding text)."""
    validation = v.get("validation") or {}
    usage = v.get("token_usage") or []
    return {
        "files": len(v.get("file_inventory") or []),
        "changed_files": len(v.get("changed_files") or []),
        "static_findings": len(v.get("static_findings") or []),
        "ai_files": sum(len(g) for g in v.get("file_groups") or []),
        "ai_proposed": len(v.get("candidate_findings") or []),
        "validated": len(validation.get("findings") or []),
        "rejected": len(validation.get("rejected") or []),
        "tokens": sum(int(u.get("input", 0)) + int(u.get("output", 0)) for u in usage if isinstance(u, dict)),
        "started_at": v.get("started_at"),
        "commit": v.get("commit"),
        "ai": get_settings().use_llm,  # False: AI step switched off on this server (static analysers only)
    }


def _gate_preview(v: dict, run_state: str) -> dict | None:
    """Full scans have no PR, so the graph makes no gate decision. For the UI, show what the same
    deterministic policy would decide for this code (a failed scan or report -> BLOCK, fail closed)."""
    if v.get("mode") == "pr" or run_state not in ("approved", "failed"):
        return None
    draft = v.get("report_draft") or {}
    try:
        findings = Report.model_validate(draft).findings if draft else None
    except Exception:
        findings = None
    complete = bool(draft.get("scan_complete")) and run_state != "failed"
    return decide(
        findings, report_approved=v.get("report_status") == "approved", scan_complete=complete
    ).model_dump(mode="json")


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
