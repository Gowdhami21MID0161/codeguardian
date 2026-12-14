"""PR decision policy (spec 4.4, CLAUDE.md rule 3). Pure functions; nothing here reads LLM text.

scan failed / timed out / report not approved / anything unvalidated -> BLOCK (fail closed, no override)
any validated critical/major vulnerability, bug or error              -> BLOCK (reviewer may override)
only minor findings or code smells                                    -> APPROVE_WITH_WARNINGS
no findings                                                           -> APPROVE
reviewer override of an overridable BLOCK                             -> APPROVE (user, reason, time kept)
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from common.models import Category, Finding, Severity

BLOCKING_CATEGORIES = {Category.VULNERABILITY, Category.BUG, Category.ERROR}
BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.MAJOR}


class Decision(StrEnum):
    APPROVE = "approve"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    BLOCK = "block"


class Override(BaseModel):
    user: str = Field(min_length=1)
    reason: str = Field(min_length=10)
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class GateResult(BaseModel):
    decision: Decision
    reasons: list[str]
    blocking_ids: list[str] = Field(default_factory=list)
    warning_ids: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    fail_closed: bool = False  # blocked because the pipeline could not vouch for the result
    override: Override | None = None

    @property
    def overridable(self) -> bool:
        return self.decision == Decision.BLOCK and not self.fail_closed and self.override is None

    @property
    def passed(self) -> bool:
        return self.decision != Decision.BLOCK


def is_blocking(f: Finding) -> bool:
    return f.category in BLOCKING_CATEGORIES and f.severity in BLOCKING_SEVERITIES


def fail_closed(reason: str) -> GateResult:
    return GateResult(decision=Decision.BLOCK, reasons=[f"fail closed: {reason}"], fail_closed=True)


def decide(findings: list[Finding] | None, *, report_approved: bool, scan_complete: bool) -> GateResult:
    if not scan_complete:
        return fail_closed("scan did not complete")
    if not report_approved or findings is None:
        return fail_closed("report validation failed")
    unvalidated = [f.id for f in findings if not f.validated]
    if unvalidated:
        return fail_closed(f"{len(unvalidated)} finding(s) were not validated")

    counts = {s.value: sum(f.severity == s for f in findings) for s in Severity}
    blocking = [f for f in findings if is_blocking(f)]
    warnings = [f for f in findings if not is_blocking(f)]
    if blocking:
        kinds = sorted({f"{f.severity.value} {f.category.value}" for f in blocking})
        return GateResult(
            decision=Decision.BLOCK,
            reasons=[f"{len(blocking)} blocking finding(s): {', '.join(kinds)}"],
            blocking_ids=[f.id for f in blocking],
            warning_ids=[f.id for f in warnings],
            counts=counts,
        )
    if warnings:
        return GateResult(
            decision=Decision.APPROVE_WITH_WARNINGS,
            reasons=[f"{len(warnings)} non-blocking finding(s) (minor or code smell)"],
            warning_ids=[f.id for f in warnings],
            counts=counts,
        )
    return GateResult(decision=Decision.APPROVE, reasons=["no findings"], counts=counts)


def apply_override(result: GateResult, override: Override) -> GateResult:
    if not result.overridable:
        raise ValueError("only a policy BLOCK can be overridden (not a fail-closed block, not twice)")
    return result.model_copy(
        update={
            "decision": Decision.APPROVE,
            "override": override,
            "reasons": [*result.reasons, f"overridden by {override.user}: {override.reason}"],
        }
    )
