"""Report Validator Agent skills (A2A)."""

from __future__ import annotations

from services.runtime import AgentInfo, AgentRuntime, Handler, SkillInfo

AGENT = AgentInfo(
    name="report-validator",
    title="CodeGuardian Report Validator Agent",
    description="Checks a draft report mechanically (schema, counts, secrets, duplicates, real locations) "
    "and with an LLM judgement; any blocking defect sends the report back for a rebuild.",
    skills=(
        SkillInfo(
            "validate_report",
            "Validate report",
            "Returns approved=true or the list of defects (blocking ones prevent publishing).",
            ("validation", "report"),
        ),
    ),
)


def handlers(rt: AgentRuntime) -> dict[str, Handler]:
    async def validate_report(p: dict) -> dict:
        verdict = await rt.report_validator.validate(p["report"], rt.lines_of(p["workspace"]))
        return verdict.model_dump(mode="json")

    return {"validate_report": validate_report}
