"""Dev-only fault injection for the report retry loop (gated by ALLOW_DEBUG_HOOKS in the API)."""

from __future__ import annotations

import copy


def corrupt(raw: dict) -> dict:
    """The checkpoint's corruption: one finding moved to a file that does not exist + a wrong count."""
    bad = copy.deepcopy(raw)
    if bad["findings"]:
        bad["findings"][0]["file_path"] = "app/does_not_exist.py"
    bad["summary"]["total"] += 3
    bad["summary"]["by_severity"]["critical"] = bad["summary"]["by_severity"].get("critical", 0) + 1
    return bad
