"""build_report -> validate_report loop with the retry limit (Phase 8 turns this into LangGraph nodes).

approved -> report; defects and retries left -> rebuild with the defects; otherwise -> failed (fail closed).
"""

from __future__ import annotations

from pydantic import BaseModel

from common.config import get_settings
from common.logging import get_logger
from services.report_agent.report import Report, ReportGenerator
from services.report_validator_agent.validator import LinesOf, ReportValidator, ReportVerdict
from services.validator_agent.validator import ValidationResult

log = get_logger("report_loop")


class ReportOutcome(BaseModel):
    status: str  # "approved" | "failed"
    report: Report
    verdicts: list[ReportVerdict]

    @property
    def approved(self) -> bool:
        return self.status == "approved"


async def build_validated_report(
    scan_id: str,
    validation: ValidationResult,
    generator: ReportGenerator,
    validator: ReportValidator,
    lines_of: LinesOf,
    *,
    ref: str | None = None,
    max_retries: int | None = None,
    history=None,  # memory.tracking.History: new / existing / fixed
    corrupt=None,  # test hook: callable(dict) -> dict applied to the first draft only
) -> ReportOutcome:
    retries = get_settings().max_report_retries if max_retries is None else max_retries
    verdicts: list[ReportVerdict] = []
    defects = None
    for attempt in range(1, retries + 2):  # first build + up to `retries` rebuilds
        report = await generator.build(scan_id, validation, ref=ref, attempt=attempt, defects=defects,
                                       lines_of=lines_of, history=history)  # fmt: skip
        raw = report.model_dump(mode="json")
        if corrupt and attempt == 1:
            raw = corrupt(raw)
        verdict = await validator.validate(raw, lines_of)
        verdicts.append(verdict)
        log.info("report attempt", extra={"attempt": attempt, "approved": verdict.approved,
                                          "blocking": [d.kind for d in verdict.blocking]})  # fmt: skip
        if verdict.approved:
            return ReportOutcome(status="approved", report=report, verdicts=verdicts)
        if any(d.kind in ("incomplete_scan", "validator_error") for d in verdict.blocking):
            break  # rebuilding cannot fix these
        defects = verdict.defects
    return ReportOutcome(status="failed", report=report, verdicts=verdicts)
