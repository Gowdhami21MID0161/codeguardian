"""PR Gate Agent skills (A2A). Pure policy code (rule 3): no LLM, no repository access."""

from __future__ import annotations

from common.models import Finding
from services.pr_gate_agent.policy import GateResult, Override, apply_override, decide
from services.pr_gate_agent.publish import PrRef, render
from services.runtime import AgentInfo, AgentRuntime, Handler, SkillInfo

AGENT = AgentInfo(
    name="pr-gate",
    title="CodeGuardian PR Gate Agent",
    description="Deterministic PR decision (spec 4.4): block on validated critical/major vulnerability, "
    "bug or error; approve with warnings on minor/code smells; fail closed on incomplete scans or reports.",
    skills=(
        SkillInfo(
            "decide_pr",
            "Decide PR",
            "APPROVE / APPROVE_WITH_WARNINGS / BLOCK for a validated report.",
            ("gate",),
        ),
        SkillInfo(
            "apply_override",
            "Apply reviewer override",
            "Turn an overridable BLOCK into APPROVE with user, reason and time (never a fail-closed block).",
            ("gate", "human-review"),
        ),
        SkillInfo(
            "start_check",
            "Start check run",
            "Create the in-progress 'CodeGuardian AI' check run on the PR head commit.",
            ("gate", "github"),
        ),
        SkillInfo(
            "publish_result",
            "Publish result",
            "Complete the check run (success/failure, annotations on findings) and submit the PR review "
            "(APPROVE / REQUEST_CHANGES with severity counts and the report link).",
            ("gate", "github"),
        ),
    ),
    needs_toolbox=False,
    needs_github=True,
)


def handlers(rt: AgentRuntime | None = None) -> dict[str, Handler]:
    async def decide_pr(p: dict) -> dict:
        result = decide(
            [Finding.model_validate(f) for f in p.get("findings") or []],
            report_approved=bool(p.get("report_approved")),
            scan_complete=bool(p.get("scan_complete")),
        )
        return result.model_dump(mode="json")

    async def override(p: dict) -> dict:
        result = apply_override(
            GateResult.model_validate(p["decision"]), Override.model_validate(p["override"])
        )
        return result.model_dump(mode="json")

    def github():
        if rt is None or rt.github is None:
            raise RuntimeError("GitHub is not configured for the PR Gate (GitHub App settings)")
        return rt.github

    async def start_check(p: dict) -> dict:
        pr = PrRef.model_validate(p["pr"])
        out = await github().create_check_run(
            pr.owner, pr.repo, pr.head_sha, rt.settings.github_check_name, p.get("details_url")
        )
        return {"check_run_id": out["check_run_id"]}

    async def publish_result(p: dict) -> dict:
        pr = PrRef.model_validate(p["pr"])
        gate = GateResult.model_validate(p["decision"])
        findings = [Finding.model_validate(f) for f in p.get("findings") or []]
        pub = render(
            gate, findings, scan_id=p["scan_id"], report_url=p.get("report_url"), errors=p.get("errors")
        )
        gh = github()
        check_id = pr.check_run_id
        if check_id is None:  # check could not be started earlier: create it now so the result is visible
            check_id = (
                await gh.create_check_run(pr.owner, pr.repo, pr.head_sha, rt.settings.github_check_name, None)
            )["check_run_id"]
        await gh.update_check_run(
            pr.owner,
            pr.repo,
            check_id,
            status="completed",
            conclusion=pub.conclusion,
            title=f"{rt.settings.github_check_name}: {pub.title}"[:200],
            summary=pub.summary,
            annotations=pub.annotations,
        )
        review = await gh.submit_review(
            pr.owner, pr.repo, pr.number, pub.review_event, pub.review_body, pr.head_sha
        )
        return {
            "check_run_id": check_id,
            "conclusion": pub.conclusion,
            "review_event": pub.review_event,
            "review_id": review.get("review_id"),
            "annotations": len(pub.annotations),
        }

    return {
        "decide_pr": decide_pr,
        "apply_override": override,
        "start_check": start_check,
        "publish_result": publish_result,
    }
