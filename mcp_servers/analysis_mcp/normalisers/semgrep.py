"""Semgrep JSON -> Finding."""

from __future__ import annotations

import re
from pathlib import Path

from common.models import Category, Finding, Severity
from common.sandbox import PathOutsideWorkspace, relative_to_repo

from .base import make_finding, parse_cwe, severity_for

LEVEL = {"ERROR": Severity.MAJOR, "WARNING": Severity.MINOR, "INFO": Severity.INFO}
CATEGORY = {
    "security": Category.VULNERABILITY,
    "correctness": Category.BUG,
    "best-practice": Category.CODE_SMELL,
    "maintainability": Category.CODE_SMELL,
    "performance": Category.CODE_SMELL,
}


def _owasp(meta: dict) -> str | None:
    value = meta.get("owasp")
    if isinstance(value, list):
        # prefer the 2021 edition, which our CWE table and the report use
        value = next((v for v in value if ":2021" in v), value[0] if value else None)
    if not isinstance(value, str):
        return None
    m = re.match(r"^(A\d{2}:\d{4})\s*-?\s*(.*)$", value.strip())
    return f"{m.group(1)} {m.group(2)}".strip() if m else None


def normalise(raw: dict, repo_root: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors = [f"semgrep: {e.get('message', e)}"[:300] for e in raw.get("errors", [])]
    for r in raw.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        try:
            rel = relative_to_repo(repo_root, r["path"])
        except PathOutsideWorkspace as e:
            errors.append(str(e))
            continue
        cwe = parse_cwe(meta.get("cwe"))
        category = CATEGORY.get(str(meta.get("category", "security")).lower(), Category.VULNERABILITY)
        level = LEVEL.get(extra.get("severity", "WARNING"), Severity.MINOR)
        severity = severity_for(level, cwe) if category is Category.VULNERABILITY else level
        rule = r["check_id"].split(".")[-1]
        f = make_finding(
            tool="semgrep",
            repo_root=repo_root,
            rel_path=rel,
            start=r["start"]["line"],
            end=r["end"]["line"],
            rule_id=rule,
            category=category,
            severity=severity,
            title=f"{rule}: {extra.get('message', '').splitlines()[0][:150]}",
            explanation=extra.get("message", rule),
            cwe=cwe,
            owasp=_owasp(meta),
            reference=(meta.get("references") or [None])[0] or meta.get("source"),
        )
        if f:
            findings.append(f)
    return findings, errors
