"""Report Generator Agent skills (A2A)."""

from __future__ import annotations

from memory.tracking import History
from services.report_validator_agent.validator import Defect
from services.runtime import AgentInfo, AgentRuntime, Handler, SkillInfo
from services.validator_agent.validator import ValidationResult

AGENT = AgentInfo(
    name="report",
    title="CodeGuardian Report Generator Agent",
    description="Builds the report from validated findings. Counts are computed in code; the LLM writes only "
    "the summary and, on a rebuild, rewrites explanations the Report Validator flagged.",
    skills=(
        SkillInfo(
            "build_report",
            "Build report",
            "Build (or rebuild with the validator's defects) the report for one scan.",
            ("report",),
        ),
    ),
)


def handlers(rt: AgentRuntime) -> dict[str, Handler]:
    async def build_report(p: dict) -> dict:
        report = await rt.report_generator.build(
            p["scan_id"],
            ValidationResult.model_validate(p["validation"]),
            ref=p.get("ref"),
            attempt=int(p.get("attempt", 1)),
            defects=[Defect.model_validate(x) for x in p.get("defects") or []],
            lines_of=rt.lines_of(p["workspace"]),
            history=History.model_validate(p.get("history") or {}),
        )
        return report.model_dump(mode="json")

    return {"build_report": build_report}
