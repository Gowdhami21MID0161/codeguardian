"""Code Validator Agent skills (A2A).

Feedback (false positive / accepted risk) arrives in the request: the Orchestrator owns memory, so this
agent needs no database access (least privilege).
"""

from __future__ import annotations

from common.models import Finding
from services.runtime import AgentInfo, AgentRuntime, Handler, SkillInfo
from services.validator_agent.feedback import FeedbackEntry, InMemoryFeedbackStore
from services.validator_agent.validator import CodeValidator

AGENT = AgentInfo(
    name="validator",
    title="CodeGuardian Code Validator Agent",
    description="Checks every candidate finding against the code: evidence at the reported lines, feedback "
    "suppressions, LLM verdict under a code-enforced policy (tool-backed critical/major never dismissed).",
    skills=(
        SkillInfo(
            "validate_findings",
            "Validate findings",
            "Returns validated, rejected, suppressed and disputed findings; complete=false fails the scan.",
            ("validation",),
        ),
    ),
)


def handlers(rt: AgentRuntime) -> dict[str, Handler]:
    async def validate_findings(p: dict) -> dict:
        findings = [Finding.model_validate(f) for f in p.get("findings") or []]
        feedback = InMemoryFeedbackStore(
            [FeedbackEntry.model_validate(e) for e in p.get("suppressions") or []]
        )
        validator = CodeValidator(rt.toolbox, rt.settings, rt.validator_judge, feedback, use_llm=rt.use_llm)
        result = await validator.validate(p["repo"], findings, workspace=p["workspace"])
        return result.model_dump(mode="json")

    return {"validate_findings": validate_findings}
