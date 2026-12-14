"""Tag findings new / existing against the previous run, and list what was fixed since."""

from __future__ import annotations

from pydantic import BaseModel, Field

from common.fingerprint import fingerprint
from common.models import Finding
from memory.store import FindingStatus, RunRecord, SeenFinding


class History(BaseModel):
    baseline_scan_id: str | None = None
    status: dict[str, FindingStatus] = Field(default_factory=dict)  # finding id -> new | existing
    fixed: list[SeenFinding] = Field(default_factory=list)  # in the baseline, gone now


def track(
    findings: list[Finding], previous: RunRecord | None, suppressed_fps: set[str] | None = None
) -> History:
    """Compare by fingerprint (rule + path + snippet), so moved code stays "existing".

    A finding that disappeared only because it was suppressed by feedback is not "fixed".
    """
    if previous is None:
        return History(status={f.id: "new" for f in findings})
    current = {fingerprint(f): f for f in findings}
    status: dict[str, FindingStatus] = {
        f.id: ("existing" if fp in previous.seen else "new") for fp, f in current.items()
    }
    suppressed_fps = suppressed_fps or set()
    fixed = [s for fp, s in previous.seen.items() if fp not in current and fp not in suppressed_fps]
    return History(baseline_scan_id=previous.id, status=status, fixed=fixed)
