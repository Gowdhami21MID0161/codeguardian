"""The CodeGuardian LangGraph workflow (spec 4.8).

    [GitHub PR: open_pr (check run in_progress, changed files)] ->
    prepare_repo (+ neighbours of changed modules) -> scan -(fan-out per file group)-> scan_files
    -> validate_findings -> build_report
    -> validate_report -?-> approved: publish (full) | decide_pr -> publish (pr)
                         -?-> defects and rebuilds left: build_report
                         -?-> otherwise: fail
    publish -> [GitHub PR: notify_github (check run + review via the PR Gate)]
    -?-> PR blocked by policy: human_review (interrupt; reviewer may override) -> END
    any node failing, or the global time budget running out -> fail (fail closed) -> END

State holds JSON-able dicts only (it is checkpointed to Cosmos DB after every step).
Agent steps go through `Deps.agents` (in-process or A2A, Phase 9); every call is recorded in state["hops"].
The fail-closed decision is made here, never delegated: a block must not depend on reaching an agent.
"""

from __future__ import annotations

import asyncio
import functools
import operator
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, TypedDict

from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common.config import Settings
from common.logging import get_logger, scan_context
from common.models import Finding
from common.telemetry import NODE_DURATION, tracer
from memory.store import MemoryStore, RunRecord
from memory.tracking import History, track
from services.agents import AgentError, Agents, LocalAgents, recording_hops
from services.pr_gate_agent.policy import Decision, GateResult, decide, fail_closed
from services.report_agent.render import ReportContext, context_from_state, render_all
from services.report_agent.report import Report, ReportGenerator
from services.report_validator_agent.validator import ReportValidator, ReportVerdict
from services.runtime import AgentRuntime
from services.scanner_agent.agent import FileReviewer, _merge
from services.scanner_agent.toolbox import Toolbox
from services.validator_agent.validator import ValidationResult

log = get_logger("orchestrator")


def report_context(state: dict, settings: Settings, report: Report | None = None) -> ReportContext:
    """Run facts for the report. Full scans have no PR decision: show what the same policy would decide."""
    ctx = context_from_state(state, settings)
    if ctx.decision is None and report is not None:
        ctx.decision = decide(
            report.findings, report_approved=state.get("report_status") == "approved",
            scan_complete=report.scan_complete,
        ).model_dump(mode="json")  # fmt: skip
        ctx.decision["preview"] = True
    return ctx


class ScanState(TypedDict, total=False):
    # input
    scan_id: str
    repo: str  # repository identity, e.g. "owner/name"
    repo_url: str
    ref: str
    mode: Literal["full", "pr"]
    changed_files: list[str] | None
    deadline: float  # epoch seconds: global time budget
    started_at: str
    debug_corrupt: str | None  # dev hook: "once" | "always"
    # progress
    workspace: str
    file_inventory: list[str]
    static_findings: list[dict]
    file_groups: list[list[str]]
    candidate_findings: Annotated[list[dict], operator.add]  # fan-out branches append here
    review_errors: Annotated[list[str], operator.add]
    token_usage: Annotated[list[dict], operator.add]  # scanner LLM usage per fan-out branch
    validation: dict
    validated_findings: list[dict]
    history: dict
    report_draft: dict | None
    report_status: str  # pending | draft | approved | defects | failed
    retry_count: int
    defects: list[dict]
    verdicts: Annotated[list[dict], operator.add]
    decision: dict | None
    report_url: str | None
    status: str  # running | approved | passed | blocked | overridden | failed
    errors: Annotated[list[str], operator.add]
    failed: Annotated[bool, operator.or_]
    hops: Annotated[list[dict], operator.add]  # agent calls: the scan's trace (one correlation id)
    github: dict | None  # PrRef (owner, repo, number, head_sha, check_run_id) for GitHub PRs
    neighbours: list[str]  # files added to the PR scope because they import a changed module
    commit: str | None  # commit id of the scanned tree (git clones)
    github_result: dict | None


@dataclass
class Deps:
    settings: Settings
    toolbox: Toolbox  # the Orchestrator's own: clone / remove the workspace
    store: MemoryStore
    sink: Any  # ReportSink
    agents: Agents | None = None  # None -> in-process agents built from the fields below
    github: Any = None  # read-only GitHubPort (PR files); writes go through the PR Gate agent
    github_writer: Any = None  # in-process transport only: the PR Gate's write-scoped GitHubPort
    reviewer: FileReviewer | None = None  # None -> LangChain/Azure OpenAI reviewer
    use_llm: bool = True
    validator_judge: Any = None
    report_generator: ReportGenerator | None = None
    report_validator: ReportValidator | None = None
    corrupt: Callable[[dict], dict] | None = None
    runtime: AgentRuntime | None = None
    semantic: Any = None  # memory.semantic.SemanticMemory: confirmed findings for similarity lookup

    def __post_init__(self):
        if self.agents is None:
            self.runtime = AgentRuntime(
                settings=self.settings,
                toolbox=self.toolbox,
                use_llm=self.use_llm,
                reviewer=self.reviewer,
                validator_judge=self.validator_judge,
                report_generator=self.report_generator,
                report_validator=self.report_validator,
                github=self.github_writer,
            )
            self.agents = LocalAgents(self.runtime)
        if self.corrupt is None:
            from services.report_validator_agent.debug import corrupt

            self.corrupt = corrupt


def guarded(name: str):
    """Every node: enforce the global time budget, turn any exception into a recorded failure."""

    def deco(fn):
        @functools.wraps(fn)
        async def wrapper(state: dict) -> dict:
            span_attrs = {"scan.id": state.get("scan_id") or ""}
            with (
                scan_context(state.get("scan_id")),
                tracer.start_as_current_span(f"node {name}", attributes=span_attrs),
                recording_hops() as hops,
            ):
                t0 = time.monotonic()
                out = await _run(state)
                outcome = "failed" if out.get("failed") else "ok"
                NODE_DURATION.record(time.monotonic() - t0, {"node": name, "outcome": outcome})
                return {**out, "hops": hops} if hops else out

        async def _run(state: dict) -> dict:
            remaining = state.get("deadline", time.time() + 3600) - time.time()
            if remaining <= 0:
                return {"failed": True, "errors": [f"{name}: global time budget exceeded"]}
            try:
                return await asyncio.wait_for(fn(state), remaining)
            except GraphBubbleUp:
                raise  # interrupts must reach LangGraph
            except TimeoutError:
                return {"failed": True, "errors": [f"{name}: global time budget exceeded"]}
            except AgentError as e:  # agent failed or unreachable after one retry: fail closed
                return {"failed": True, "errors": [f"{name}: {e}"[:400]]}
            except Exception as e:
                log.exception("node failed", extra={"node": name})
                return {"failed": True, "errors": [f"{name}: {type(e).__name__}: {e}"[:400]]}

        return wrapper

    return deco


def build_graph(d: Deps) -> StateGraph:
    s = d.settings

    @guarded("open_pr")
    async def open_pr(state: ScanState) -> dict:
        """GitHub PR: start the check run (PR Gate), then read the changed files (read-only token)."""
        pr = dict(state["github"])
        details = f"{s.public_base_url.rstrip('/')}/scans/{state['scan_id']}" if s.public_base_url else None
        out = await d.agents.call("pr-gate", "start_check", {"pr": pr, "details_url": details})
        pr["check_run_id"] = out["check_run_id"]
        result: dict = {"github": pr}
        if state.get("changed_files") is None:
            if d.github is None:
                return {**result, "failed": True, "errors": ["open_pr: GitHub read access is not configured"]}
            files = await d.github.get_pr_files(pr["owner"], pr["repo"], pr["number"])
            if files.get("truncated"):
                result["changed_files"] = None  # too many files to list: scan the whole repository
            else:
                result["changed_files"] = sorted(
                    f["filename"] for f in files["files"] if f["status"] != "removed"
                )
        return result

    async def neighbours(ws: str, changed: list[str], inventory: set[str]) -> list[str]:
        """Python files importing a changed module: a changed shared function can break its callers."""
        found: set[str] = set()
        for path in [c for c in changed if c.endswith(".py")][:20]:
            module = path[:-3].replace("/", ".").removesuffix(".__init__")
            parent, _, stem = module.rpartition(".")
            queries = [f"from {module} import", f"import {module}"] + (
                [f"from {parent} import {stem}"] if parent else []
            )
            for q in queries:
                hits = await d.toolbox.search_code(ws, q, "**/*.py")
                found |= {h["path"] for h in hits.get("matches", [])}
        extra = sorted((found & inventory) - set(changed))
        return extra[: s.max_neighbour_files]

    @guarded("prepare_repo")
    async def prepare_repo(state: ScanState) -> dict:
        ws = state["scan_id"]
        cloned = await d.toolbox.clone_repo(state["repo_url"], state.get("ref") or "main", ws)
        listing = await d.toolbox.list_files(ws, "**/*")
        if listing.get("truncated"):
            return {
                "workspace": ws,
                "failed": True,
                "errors": [f"prepare_repo: {listing['total']} files exceed MAX_FILES={s.max_files}"],
            }
        out = {
            "workspace": ws,
            "file_inventory": listing["files"],
            "status": "running",
            "report_status": "pending",
            "retry_count": 0,
            "commit": (cloned or {}).get("commit") if isinstance(cloned, dict) else None,
        }
        changed = state.get("changed_files")
        if state.get("mode") == "pr" and changed:
            extra = await neighbours(ws, changed, set(listing["files"]))
            if extra:
                out["neighbours"] = extra
                out["changed_files"] = sorted(set(changed) | set(extra))
        return out

    @guarded("scan")
    async def scan(state: ScanState) -> dict:
        out = await d.agents.call(
            "scanner",
            "static_scan",
            {"workspace": state["workspace"], "changed_files": state.get("changed_files")},
        )
        paths = out["ranked"] if d.use_llm or d.reviewer else []
        size = max(1, s.scan_group_size)
        groups = [paths[i : i + size] for i in range(0, len(paths), size)]
        return {"static_findings": out["static_findings"], "file_groups": groups}

    def fan_out(state: ScanState):
        if state.get("failed"):
            return "fail"
        if not state.get("file_groups"):
            return "validate_findings"
        return [
            Send(
                "scan_files",
                {
                    "scan_id": state["scan_id"],
                    "workspace": state["workspace"],
                    "group": g,
                    "static_findings": state["static_findings"],
                    "deadline": state["deadline"],
                },
            )
            for g in state["file_groups"]
        ]

    @guarded("scan_files")
    async def scan_files(branch: dict) -> dict:
        out = await d.agents.call(
            "scanner",
            "scan_files",
            {
                "workspace": branch["workspace"],
                "files": branch["group"],
                "static_findings": branch["static_findings"],
            },
        )
        findings = [Finding.model_validate(f).model_dump(mode="json") for f in out.get("findings") or []]
        return {
            "candidate_findings": findings,
            "review_errors": list(out.get("errors") or []),
            "token_usage": [out.get("tokens") or {}],
        }

    @guarded("validate_findings")
    async def validate_findings(state: ScanState) -> dict:
        if state.get("failed"):  # a fan-out branch failed; routing sends us to fail
            return {}
        if state.get("review_errors"):
            return {"failed": True, "errors": [f"scan incomplete: {e}" for e in state["review_errors"]]}
        used = sum(int(t.get("input", 0)) + int(t.get("output", 0)) for t in state.get("token_usage") or [])
        if used > s.max_tokens_per_scan:  # cost limit (rule 8): over budget is not a trustworthy scan
            return {"failed": True, "errors": [f"token budget exceeded: {used} > {s.max_tokens_per_scan}"]}
        static = [Finding.model_validate(f) for f in state.get("static_findings", [])]
        llm = [Finding.model_validate(f) for f in state.get("candidate_findings", [])]
        merged = _merge(static, llm)
        suppressions = await d.store.suppressions(state["repo"])  # memory stays with the Orchestrator
        out = await d.agents.call(
            "validator",
            "validate_findings",
            {
                "repo": state["repo"],
                "workspace": state["workspace"],
                "findings": [f.model_dump(mode="json") for f in merged],
                "suppressions": [e.model_dump(mode="json") for e in suppressions.values()],
            },
        )
        v = ValidationResult.model_validate(out)
        if not v.complete:
            return {
                "validation": v.model_dump(mode="json"),
                "failed": True,
                "errors": [f"validation incomplete: {e}" for e in v.errors],
            }
        previous = await d.store.last_run(
            state["repo"], exclude=state["scan_id"], mode=state.get("mode", "full")
        )
        history = track(v.findings, previous, {x.fingerprint for x in v.suppressed})
        return {
            "validation": v.model_dump(mode="json"),
            "history": history.model_dump(mode="json"),
            "validated_findings": [f.model_dump(mode="json") for f in v.findings],
        }

    @guarded("build_report")
    async def build_report(state: ScanState) -> dict:
        attempt = state.get("retry_count", 0) + 1
        out = await d.agents.call(
            "report",
            "build_report",
            {
                "scan_id": state["scan_id"],
                "validation": state["validation"],
                "ref": state.get("ref"),
                "attempt": attempt,
                "defects": state.get("defects") or [],
                "workspace": state["workspace"],
                "history": History.model_validate(state.get("history") or {}).model_dump(mode="json"),
            },
        )
        draft = Report.model_validate(out).model_dump(mode="json")
        hook = state.get("debug_corrupt")
        if hook == "always" or (hook == "once" and attempt == 1):
            draft = d.corrupt(draft)
        return {"report_draft": draft, "report_status": "draft"}

    @guarded("validate_report")
    async def validate_report(state: ScanState) -> dict:
        out = await d.agents.call(
            "report-validator",
            "validate_report",
            {"report": state["report_draft"], "workspace": state["workspace"]},
        )
        verdict = ReportVerdict.model_validate(out)
        summary = {
            "attempt": state.get("retry_count", 0) + 1,
            "approved": verdict.approved,
            "blocking": [f"{x.kind}:{x.finding_id or '-'}" for x in verdict.blocking],
        }
        if verdict.approved:
            return {"report_status": "approved", "verdicts": [summary], "defects": []}
        terminal = any(x.kind in ("incomplete_scan", "validator_error") for x in verdict.blocking)
        return {
            "report_status": "failed" if terminal else "defects",
            "retry_count": state.get("retry_count", 0) + 1,
            "defects": [x.model_dump(mode="json") for x in verdict.defects],
            "verdicts": [summary],
        }

    def after_validate_report(state: ScanState) -> str:
        if state.get("failed"):
            return "fail"
        if state.get("report_status") == "approved":
            return "decide_pr" if state.get("mode") == "pr" else "publish"
        if state.get("report_status") == "defects" and state.get("retry_count", 0) <= s.max_report_retries:
            return "build_report"
        return "fail"

    @guarded("decide_pr")
    async def decide_pr(state: ScanState) -> dict:
        report = Report.model_validate(state["report_draft"])
        out = await d.agents.call(
            "pr-gate",
            "decide_pr",
            {
                "findings": [f.model_dump(mode="json") for f in report.findings],
                "report_approved": state.get("report_status") == "approved",
                "scan_complete": report.scan_complete,
            },
        )
        return {"decision": GateResult.model_validate(out).model_dump(mode="json")}

    async def remember(state: ScanState, report: Report) -> None:
        """Semantic memory: confirmed findings of an approved report. Best effort, never affects the scan."""
        if d.semantic is None or not report.findings:
            return
        try:
            n = await asyncio.to_thread(d.semantic.remember, state["repo"], state["scan_id"], report.findings)
            log.info("semantic memory updated", extra={"scan_id": state["scan_id"], "findings": n})
        except Exception as e:
            log.warning("semantic memory not updated", extra={"error": str(e)[:200]})

    @guarded("publish")
    async def publish(state: ScanState) -> dict:
        report = Report.model_validate(state["report_draft"])
        ctx = report_context(state, s, report)
        files = await asyncio.to_thread(render_all, report, ctx)
        extra = {k: v for k, v in files.items() if k in ("html", "pdf")}
        if "pdf_error" in files:
            log.warning("PDF report not rendered", extra={"error": files["pdf_error"]})
        url = await d.sink.write(state["repo"], state["scan_id"], files["json"], files["md"], extra)
        await remember(state, report)
        decision = GateResult.model_validate(state["decision"]) if state.get("decision") else None
        if state.get("mode") == "pr":
            status = "blocked" if decision and decision.decision == Decision.BLOCK else "passed"
        else:
            status = "approved"
        await d.store.save_run(
            RunRecord(
                id=state["scan_id"],
                repo=state["repo"],
                ref=state.get("ref"),
                mode=state.get("mode", "full"),
                status=status,
                started_at=datetime.fromisoformat(state["started_at"]),
                summary=report.summary.model_dump(),
                suppressed=len(report.suppressed),
                report_url=url,
                decision=decision.decision.value if decision else None,
            ),
            report.findings,
            report.status,
        )
        await _cleanup(state)
        return {"report_url": url, "status": status}

    async def publish_to_github(state: ScanState, decision: dict, findings: list[dict], errors=None) -> dict:
        return await d.agents.call(
            "pr-gate",
            "publish_result",
            {
                "pr": state["github"],
                "decision": decision,
                "findings": findings,
                "scan_id": state["scan_id"],
                "report_url": _report_link(state),
                "errors": errors or [],
            },
        )

    def _report_link(state: ScanState) -> str | None:
        if s.public_base_url:
            return f"{s.public_base_url.rstrip('/')}/scans/{state['scan_id']}/report?format=md"
        return state.get("report_url")

    @guarded("notify_github")
    async def notify_github(state: ScanState) -> dict:
        report = Report.model_validate(state["report_draft"])
        out = await publish_to_github(
            state, state["decision"], [f.model_dump(mode="json") for f in report.findings]
        )
        return {"github_result": out}

    def after_publish(state: ScanState) -> str:
        if state.get("failed"):
            return "fail"
        if state.get("github") and not state.get("github_result"):
            return "notify_github"
        decision = GateResult.model_validate(state["decision"]) if state.get("decision") else None
        return "human_review" if decision and decision.overridable else END

    async def human_review(state: ScanState) -> dict:
        """Interrupt: the run waits here until a reviewer answers POST /scans/{id}/override."""
        answer = interrupt(
            {
                "scan_id": state["scan_id"],
                "decision": state["decision"],
                "question": "Override this block? Send approve=true with a reason.",
            }
        )
        if not isinstance(answer, dict) or not answer.get("approve"):
            return {"status": "blocked"}
        with scan_context(state["scan_id"]), recording_hops() as hops:
            try:
                out = await d.agents.call(
                    "pr-gate",
                    "apply_override",
                    {
                        "decision": state["decision"],
                        "override": {"user": answer.get("user"), "reason": answer.get("reason")},
                    },
                )
                result = GateResult.model_validate(out)
            except AgentError as e:
                return {"status": "blocked", "errors": [f"override rejected: {e}"[:300]], "hops": hops}
        await d.store.update_run(
            state["repo"],
            state["scan_id"],
            decision=result.decision.value,
            status="overridden",
            override=result.override.model_dump(mode="json"),
        )
        log.info("block overridden", extra={"scan_id": state["scan_id"], "user": result.override.user})
        out = {"decision": result.model_dump(mode="json"), "status": "overridden", "hops": hops}
        if state.get("github"):
            with scan_context(state["scan_id"]), recording_hops() as more:
                try:
                    report = Report.model_validate(state["report_draft"])
                    out["github_result"] = await publish_to_github(
                        state, out["decision"], [f.model_dump(mode="json") for f in report.findings]
                    )
                except Exception as e:  # the check stays failed on GitHub: still blocked there (fail safe)
                    out["errors"] = [f"override not published to GitHub: {e}"[:300]]
            out["hops"] = hops + more
        return out

    async def fail(state: ScanState) -> dict:
        errors = state.get("errors") or ["unknown failure"]
        if state.get("report_status") in ("defects", "failed") and not state.get("failed"):
            errors = [*errors, f"report rejected after {state.get('retry_count', 0)} attempt(s)"]
        decision = fail_closed("; ".join(errors)[:300]) if state.get("mode") == "pr" else None
        try:
            await d.store.save_run(
                RunRecord(
                    id=state["scan_id"],
                    repo=state["repo"],
                    ref=state.get("ref"),
                    mode=state.get("mode", "full"),
                    status="failed",
                    started_at=datetime.fromisoformat(state["started_at"]),
                    errors=errors[-20:],
                    decision=decision.decision.value if decision else None,
                ),
                [],
            )
        except Exception:
            log.exception("could not store failed run")
        await _cleanup(state)
        out: dict = {"status": "failed", "errors": errors[len(state.get("errors") or []) :]}
        if decision:
            out["decision"] = decision.model_dump(mode="json")
        if decision and state.get("github") and not state.get("github_result"):
            # Make the fail-closed block visible on the PR. If even this fails, the check never turns
            # green, so branch protection still blocks the merge.
            with scan_context(state["scan_id"]), recording_hops() as hops:
                try:
                    out["github_result"] = await publish_to_github(
                        state, out["decision"], [], errors=errors[-5:]
                    )
                except Exception as e:
                    log.error("could not publish fail-closed result to GitHub", extra={"error": str(e)[:300]})
                    out["errors"] = [*out["errors"], f"GitHub not updated: {e}"[:300]]
            out["hops"] = hops
        return out

    async def _cleanup(state: ScanState) -> None:
        if d.runtime is not None:
            d.runtime.forget(state.get("workspace", ""))
        if state.get("workspace"):
            try:
                await d.toolbox.remove_repo(state["workspace"])
            except Exception:
                log.warning("workspace cleanup failed", extra={"workspace": state["workspace"]})

    def ok_or_fail(next_node: str):
        return lambda state: "fail" if state.get("failed") else next_node

    g = StateGraph(ScanState)
    for name, fn in [
        ("open_pr", open_pr),
        ("prepare_repo", prepare_repo),
        ("scan", scan),
        ("scan_files", scan_files),
        ("validate_findings", validate_findings),
        ("build_report", build_report),
        ("validate_report", validate_report),
        ("decide_pr", decide_pr),
        ("publish", publish),
        ("notify_github", notify_github),
        ("human_review", human_review),
        ("fail", fail),
    ]:
        g.add_node(name, fn)
    g.add_conditional_edges(
        START, lambda st: "open_pr" if st.get("github") else "prepare_repo", ["open_pr", "prepare_repo"]
    )
    g.add_conditional_edges("open_pr", ok_or_fail("prepare_repo"), ["prepare_repo", "fail"])
    g.add_conditional_edges("prepare_repo", ok_or_fail("scan"), ["scan", "fail"])
    g.add_conditional_edges("scan", fan_out, ["scan_files", "validate_findings", "fail"])
    g.add_edge("scan_files", "validate_findings")
    g.add_conditional_edges("validate_findings", ok_or_fail("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", ok_or_fail("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges(
        "validate_report", after_validate_report, ["decide_pr", "publish", "build_report", "fail"]
    )
    g.add_conditional_edges("decide_pr", ok_or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", after_publish, ["notify_github", "human_review", "fail", END])
    g.add_conditional_edges("notify_github", after_publish, ["human_review", "fail", END])
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    return g


def initial_state(
    scan_id: str,
    repo: str,
    repo_url: str,
    ref: str,
    mode: str,
    settings: Settings,
    changed_files: list[str] | None = None,
    debug_corrupt: str | None = None,
) -> ScanState:
    return ScanState(
        scan_id=scan_id,
        repo=repo,
        repo_url=repo_url,
        ref=ref,
        mode=mode,
        changed_files=changed_files,
        deadline=time.time() + settings.run_timeout_seconds,
        started_at=datetime.now(UTC).isoformat(),
        debug_corrupt=debug_corrupt,
        errors=[],
        failed=False,
        candidate_findings=[],
        review_errors=[],
        verdicts=[],
        hops=[],
    )
