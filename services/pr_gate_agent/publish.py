"""What the PR gate shows in GitHub: check conclusion, annotations, check summary, review. Pure functions.

The conclusion and review event come from the GateResult only (rule 3), never from finding text.
Finding text is repository-derived (untrusted): it is masked and length-capped, and shown as data.
"""

from __future__ import annotations

from pydantic import BaseModel

from common.logging import mask_secrets
from common.models import Finding
from services.pr_gate_agent.policy import Decision, GateResult

SEVERITIES = ("critical", "major", "minor", "info")
MAX_ANNOTATIONS = 200  # GitHub keeps the first 50 per update; the client sends them in chunks
MAX_LISTED = 25


class PrRef(BaseModel):
    owner: str
    repo: str
    number: int
    head_sha: str
    check_run_id: int | None = None


class Publication(BaseModel):
    conclusion: str  # success | failure
    title: str
    summary: str
    annotations: list[dict]
    review_event: str  # APPROVE | REQUEST_CHANGES
    review_body: str


def _clean(text: str, n: int) -> str:
    return mask_secrets(" ".join(str(text).split()))[:n]


def _counts(findings: list[Finding]) -> str:
    by = {s: 0 for s in SEVERITIES}
    for f in findings:
        by[f.severity.value] += 1
    return " · ".join(f"{s}: {by[s]}" for s in SEVERITIES)


def annotations(findings: list[Finding], gate: GateResult) -> list[dict]:
    blocking = set(gate.blocking_ids)
    out = []
    ordered = sorted(findings, key=lambda f: (f.id not in blocking, SEVERITIES.index(f.severity.value)))
    for f in ordered[:MAX_ANNOTATIONS]:
        level = (
            "failure"
            if f.id in blocking
            else "warning"
            if f.severity.value in ("major", "minor")
            else "notice"
        )
        tag = " · ".join(
            x for x in (f.severity.value.upper(), f.category.value, f.cwe or "", f.rule_id or "") if x
        )
        out.append(
            {
                "path": f.file_path,
                "start_line": f.start_line,
                "end_line": max(f.end_line, f.start_line),
                "annotation_level": level,
                "title": _clean(f"{f.title} [{tag}]", 255),
                "message": _clean(f"{f.explanation}\n\nSuggested fix: {f.suggested_fix}", 4000),
            }
        )
    return out


def render(
    gate: GateResult,
    findings: list[Finding],
    *,
    scan_id: str,
    report_url: str | None,
    errors: list[str] | None = None,
) -> Publication:
    blocked = gate.decision == Decision.BLOCK
    link = f"[Full report]({report_url})" if report_url else f"Report: scan `{scan_id}`"
    if gate.fail_closed:
        title = "Blocked: scan did not complete (fail closed)"
    elif gate.override is not None:
        title = f"Approved by reviewer override ({gate.override.user})"
    elif blocked:
        title = f"Blocked: {len(gate.blocking_ids)} blocking finding(s)"
    elif gate.decision == Decision.APPROVE_WITH_WARNINGS:
        title = f"Approved with {len(gate.warning_ids)} warning(s)"
    else:
        title = "Approved: no findings"

    lines = [f"**{title}**", "", f"Findings — {_counts(findings)}", ""]
    lines += [f"- {_clean(r, 300)}" for r in gate.reasons]
    if gate.override is not None:
        o = gate.override
        lines += ["", f"Override by **{_clean(o.user, 100)}** at {o.at.isoformat()}: {_clean(o.reason, 500)}"]
    if errors:
        lines += ["", "Errors:"] + [f"- `{_clean(e, 300)}`" for e in errors[:5]]
    blocking = [f for f in findings if f.id in set(gate.blocking_ids)]
    if blocking:
        lines += ["", "| Severity | Category | Location | Finding |", "|---|---|---|---|"]
        for f in blocking[:MAX_LISTED]:
            lines.append(
                f"| {f.severity.value} | {f.category.value} | `{_clean(f.file_path, 120)}:{f.start_line}` "
                f"| {_clean(f.title, 120).replace('|', '/')} |"
            )
        if len(blocking) > MAX_LISTED:
            lines.append(f"| | | | … and {len(blocking) - MAX_LISTED} more |")
    lines += [
        "",
        link,
        "",
        f"_CodeGuardian AI · scan `{scan_id}` · decision made by policy code, not the LLM._",
    ]
    summary = "\n".join(lines)

    blocked_now = blocked and gate.override is None
    return Publication(
        conclusion="failure" if blocked_now else "success",
        title=title,
        summary=summary,
        annotations=[] if gate.fail_closed else annotations(findings, gate),
        review_event="REQUEST_CHANGES" if blocked_now else "APPROVE",
        review_body=summary,
    )
