"""Phase 11B: the same agents, orchestrated by Microsoft Agent Framework workflows instead of LangGraph.

sequential : Scanner -> Validator -> Report (build + validate, <= MAX_REPORT_RETRIES rebuilds) -> PR Gate
concurrent : Scanner -> {security lane, quality lane} (validated in parallel) -> fan-in -> Report -> PR Gate
             security = vulnerabilities, quality = bugs / errors / code smells

Executors reach the agents through the existing transport (`LocalAgents` in-process or `A2AAgents`), so
every call is still an authenticated A2A hop with the scan's correlation id. Policy is unchanged: any
failure travels down the chain as `failed`, and the PR Gate turns it into a fail-closed BLOCK. A crash or
timeout of the workflow itself is also a fail-closed BLOCK (`run_workflow`).

agent-framework-core 1.27.0 (WorkflowBuilder: add_chain / add_fan_out_edges / add_fan_in_edges).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import Any, Literal, Never

from agent_framework import Executor, InMemoryCheckpointStorage, WorkflowBuilder, WorkflowContext, handler

from common.config import Settings
from common.logging import get_logger, scan_context
from common.models import Finding
from memory.tracking import History
from services.agents import AgentError, Agents, recording_hops
from services.maf.pr_gate import GateRun, build_pr_gate_agent, port_tools
from services.pr_gate_agent.policy import GateResult, fail_closed
from services.pr_gate_agent.publish import PrRef, render
from services.report_agent.report import Report
from services.scanner_agent.agent import _merge

log = get_logger("maf.workflows")
SECURITY = {"vulnerability"}


@dataclass
class Job:
    scan_id: str
    repo: str
    workspace: str
    changed_files: list[str] | None = None
    pr: dict | None = None  # PrRef (with check_run_id) for PR mode
    suppressions: list[dict] = field(default_factory=list)
    failed: str | None = None


@dataclass
class Scanned:
    job: Job
    findings: list[dict] = field(default_factory=list)


@dataclass
class Lane:
    job: Job
    name: str
    validation: dict | None = None


@dataclass
class Validated:
    job: Job
    validation: dict | None = None


@dataclass
class Reported:
    job: Job
    report: dict | None = None
    approved: bool = False
    attempts: int = 0


@dataclass
class GateOutcome:
    scan_id: str
    decision: dict
    report: dict | None
    report_attempts: int
    github: dict | None = None
    gate_agent: dict | None = None  # violations / fallback, when the MAF PR Gate agent ran
    errors: list[str] = field(default_factory=list)


@dataclass
class WorkflowDeps:
    settings: Settings
    agents: Agents
    use_llm: bool = False
    chat_client: Any = None  # MAF chat client for the PR Gate agent; None -> deterministic publish
    github_tools: Any = None  # github-mcp MCPStreamableHTTPTool, or port_tools(GitHubPort)


def _fail(job: Job, where: str, e: Exception) -> Job:
    log.warning("maf %s failed: %s", where, e)
    return replace(job, failed=job.failed or f"{where}: {e}")


class ScannerExecutor(Executor):
    def __init__(self, d: WorkflowDeps):
        super().__init__(id="scanner")
        self.d = d

    @handler
    async def run(self, job: Job, ctx: WorkflowContext[Scanned]) -> None:
        try:
            out = await self.d.agents.call(
                "scanner", "static_scan", {"workspace": job.workspace, "changed_files": job.changed_files}
            )
            static = [Finding.model_validate(f) for f in out["static_findings"]]
            llm: list[Finding] = []
            if self.d.use_llm:
                size = max(1, self.d.settings.scan_group_size)
                paths = out["ranked"]
                groups = [paths[i : i + size] for i in range(0, len(paths), size)]
                payload = [f.model_dump(mode="json") for f in static]
                results = await asyncio.gather(
                    *(self.d.agents.call("scanner", "scan_files",
                                         {"workspace": job.workspace, "files": g, "static_findings": payload})
                      for g in groups)
                )  # fmt: skip
                for r in results:
                    if r.get("errors"):
                        raise AgentError(f"scan incomplete: {r['errors'][:3]}")
                    llm += [Finding.model_validate(f) for f in r.get("findings") or []]
            merged = _merge(static, llm)
            await ctx.send_message(Scanned(job, [f.model_dump(mode="json") for f in merged]))
        except Exception as e:  # noqa: BLE001 - every failure becomes fail closed downstream
            await ctx.send_message(Scanned(_fail(job, "scan", e)))


async def _validate(d: WorkflowDeps, job: Job, findings: list[dict]) -> dict:
    out = await d.agents.call(
        "validator",
        "validate_findings",
        {
            "repo": job.repo,
            "workspace": job.workspace,
            "findings": findings,
            "suppressions": job.suppressions,
        },
    )
    if not out.get("complete"):
        raise AgentError(f"validation incomplete: {(out.get('errors') or [])[:3]}")
    return out


class ValidatorExecutor(Executor):
    def __init__(self, d: WorkflowDeps):
        super().__init__(id="validator")
        self.d = d

    @handler
    async def run(self, msg: Scanned, ctx: WorkflowContext[Validated]) -> None:
        if msg.job.failed:
            await ctx.send_message(Validated(msg.job))
            return
        try:
            await ctx.send_message(Validated(msg.job, await _validate(self.d, msg.job, msg.findings)))
        except Exception as e:  # noqa: BLE001
            await ctx.send_message(Validated(_fail(msg.job, "validate", e)))


class LaneExecutor(Executor):
    """One concern of the concurrent variant: validates only its own slice of the evidence."""

    def __init__(self, d: WorkflowDeps, name: Literal["security", "quality"]):
        super().__init__(id=f"{name}-lane")
        self.d, self.name = d, name

    @handler
    async def run(self, msg: Scanned, ctx: WorkflowContext[Lane]) -> None:
        if msg.job.failed:
            await ctx.send_message(Lane(msg.job, self.name))
            return
        mine = [f for f in msg.findings if (f["category"] in SECURITY) == (self.name == "security")]
        try:
            await ctx.send_message(Lane(msg.job, self.name, await _validate(self.d, msg.job, mine)))
        except Exception as e:  # noqa: BLE001
            await ctx.send_message(Lane(_fail(msg.job, f"{self.name} lane", e), self.name))


class LaneJoin(Executor):
    """Fan-in: both lanes must be complete, otherwise the whole scan fails closed."""

    def __init__(self):
        super().__init__(id="join")

    @handler
    async def run(self, lanes: list[Lane], ctx: WorkflowContext[Validated]) -> None:
        job = lanes[0].job
        failed = [ln.job.failed for ln in lanes if ln.job.failed]
        if failed or len(lanes) != 2 or any(ln.validation is None for ln in lanes):
            reason = "; ".join(failed) or "a lane produced no result"
            await ctx.send_message(Validated(replace(job, failed=reason)))
            return
        a, b = (ln.validation for ln in sorted(lanes, key=lambda ln: ln.name))
        merged = dict(a)
        for key in ("findings", "rejected", "suppressed", "disputed", "errors"):
            merged[key] = list(a.get(key) or []) + list(b.get(key) or [])
        merged["notes"] = {**(a.get("notes") or {}), **(b.get("notes") or {})}
        merged["complete"] = bool(a.get("complete") and b.get("complete"))
        await ctx.send_message(Validated(job, merged))


class ReportExecutor(Executor):
    """Build -> validate, rebuilding with the defects at most MAX_REPORT_RETRIES times (spec 6B)."""

    def __init__(self, d: WorkflowDeps):
        super().__init__(id="report")
        self.d = d

    @handler
    async def run(self, msg: Validated, ctx: WorkflowContext[Reported]) -> None:
        job = msg.job
        if job.failed:
            await ctx.send_message(Reported(job))
            return
        defects: list[dict] = []
        draft = None
        attempt = 0
        try:
            for attempt in range(1, self.d.settings.max_report_retries + 2):
                draft = await self.d.agents.call(
                    "report",
                    "build_report",
                    {"scan_id": job.scan_id, "validation": msg.validation, "ref": None, "attempt": attempt,
                     "defects": defects, "workspace": job.workspace,
                     "history": History().model_dump(mode="json")},
                )  # fmt: skip
                draft = Report.model_validate(draft).model_dump(mode="json")
                verdict = await self.d.agents.call(
                    "report-validator", "validate_report", {"report": draft, "workspace": job.workspace}
                )
                if verdict.get("approved"):
                    await ctx.send_message(Reported(job, draft, True, attempt))
                    return
                blocking = [x.get("kind") for x in verdict.get("defects") or [] if x.get("blocking", True)]
                if {"incomplete_scan", "validator_error"} & set(blocking):
                    break
                defects = verdict.get("defects") or []
            job = replace(job, failed=f"report validation failed after {attempt} attempt(s)")
        except Exception as e:  # noqa: BLE001
            job = _fail(job, "report", e)
        await ctx.send_message(Reported(job, draft, False, attempt))


class GateExecutor(Executor):
    def __init__(self, d: WorkflowDeps):
        super().__init__(id="pr-gate")
        self.d = d

    @handler
    async def run(self, msg: Reported, ctx: WorkflowContext[Never, GateOutcome]) -> None:
        job, errors = msg.job, []
        findings = (msg.report or {}).get("findings") or []
        if job.failed:
            gate = fail_closed(job.failed)
            errors.append(job.failed)
        else:
            try:
                gate = GateResult.model_validate(
                    await self.d.agents.call(
                        "pr-gate",
                        "decide_pr",
                        {"findings": findings, "report_approved": msg.approved,
                         "scan_complete": bool((msg.report or {}).get("scan_complete"))},
                    )
                )  # fmt: skip
            except Exception as e:  # noqa: BLE001
                gate = fail_closed(f"decide_pr: {e}")
                errors.append(str(e))
        out = GateOutcome(job.scan_id, gate.model_dump(mode="json"), msg.report, msg.attempts, errors=errors)
        if job.pr:
            out.github, out.gate_agent = await self._publish(job, gate, findings, errors)
        await ctx.yield_output(out)

    async def _publish(self, job: Job, gate: GateResult, findings: list[dict], errors: list[str]):
        pr = PrRef.model_validate(job.pr)
        agent_info = None
        if self.d.chat_client is not None and self.d.github_tools is not None and pr.check_run_id is not None:
            pub = render(gate, [Finding.model_validate(f) for f in findings], scan_id=job.scan_id,
                         report_url=None, errors=errors or None)  # fmt: skip
            run = GateRun(pr, pr.check_run_id, gate, pub, self.d.settings.github_check_name)
            try:
                agent = build_pr_gate_agent(self.d.chat_client, run, self.d.github_tools)
                reply = await asyncio.wait_for(agent.run(f"Publish the result of scan {job.scan_id}."),
                                               self.d.settings.llm_timeout_seconds)  # fmt: skip
                agent_info = {"reply": (reply.text or "")[:300], "violations": run.violations}
            except Exception as e:  # noqa: BLE001
                agent_info = {"error": str(e)[:300], "violations": run.violations}
            agent_info["published"] = sorted(run.published)
            if run.complete:
                return {"conclusion": pub.conclusion, "review_event": pub.review_event,
                        "annotations": len(pub.annotations), "by": "maf-agent"}, agent_info  # fmt: skip
            agent_info["fallback"] = True  # the agent skipped or failed a write: publish deterministically
        try:
            res = await self.d.agents.call(
                "pr-gate",
                "publish_result",
                {"pr": pr.model_dump(mode="json"), "decision": gate.model_dump(mode="json"),
                 "findings": findings, "scan_id": job.scan_id, "report_url": None, "errors": errors or None},
            )  # fmt: skip
            return {**res, "by": "pr-gate-skill"}, agent_info
        except Exception as e:  # noqa: BLE001 - check stays in progress / failed; the decision is unchanged
            errors.append(f"GitHub not updated: {e}")
            return None, agent_info


def build_workflow(
    d: WorkflowDeps, variant: Literal["sequential", "concurrent"] = "sequential", checkpoints=None
):
    scanner, report, gate = ScannerExecutor(d), ReportExecutor(d), GateExecutor(d)
    b = WorkflowBuilder(
        name=f"codeguardian-{variant}",
        start_executor=scanner,
        checkpoint_storage=checkpoints,
        max_iterations=20,
    )
    if variant == "sequential":
        b.add_chain([scanner, ValidatorExecutor(d), report, gate])
    else:
        sec, qual, join = LaneExecutor(d, "security"), LaneExecutor(d, "quality"), LaneJoin()
        b.add_fan_out_edges(scanner, [sec, qual]).add_fan_in_edges([sec, qual], join)
        b.add_chain([join, report, gate])
    return b.build()


async def run_workflow(
    d: WorkflowDeps, job: Job, variant: Literal["sequential", "concurrent"] = "sequential", checkpoints=None
) -> tuple[GateOutcome, list[dict]]:
    """Run one scan; returns the outcome and the agent hops in call order. Never raises: fails closed."""
    with scan_context(job.scan_id), recording_hops() as hops:
        try:
            wf = build_workflow(d, variant, checkpoints or InMemoryCheckpointStorage())
            result = await asyncio.wait_for(wf.run(job), d.settings.run_timeout_seconds)
            outputs = [o for o in result.get_outputs() if isinstance(o, GateOutcome)]
            if len(outputs) != 1:
                raise RuntimeError(f"workflow produced {len(outputs)} outcomes")
            return outputs[0], hops
        except Exception as e:  # noqa: BLE001
            reason = "time budget exceeded" if isinstance(e, TimeoutError) else f"workflow error: {e}"
            gate = fail_closed(reason)
            out = GateOutcome(job.scan_id, gate.model_dump(mode="json"), None, 0, errors=[reason])
            if job.pr:  # GitHub must show the fail-closed result, never a check stuck "in progress"
                try:
                    res = await d.agents.call(
                        "pr-gate",
                        "publish_result",
                        {"pr": job.pr, "decision": out.decision, "findings": [], "scan_id": job.scan_id,
                         "report_url": None, "errors": [reason]},
                    )  # fmt: skip
                    out.github = {**res, "by": "pr-gate-skill"}
                except Exception as pe:  # noqa: BLE001
                    out.errors.append(f"GitHub not updated: {pe}")
            return out, hops


__all__ = ["GateOutcome", "Job", "WorkflowDeps", "build_workflow", "port_tools", "run_workflow"]
