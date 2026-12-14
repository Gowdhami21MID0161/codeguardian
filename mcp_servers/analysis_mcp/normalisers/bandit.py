"""Bandit JSON -> Finding."""

from __future__ import annotations

from pathlib import Path

from common.models import Category, Finding, Severity
from common.sandbox import PathOutsideWorkspace, relative_to_repo

from .base import make_finding, parse_cwe, severity_for

LEVEL = {"HIGH": Severity.MAJOR, "MEDIUM": Severity.MINOR, "LOW": Severity.MINOR}
# "Module X imported" warnings: the dangerous *call* is reported separately, so these are noise.
SKIP = {"B403", "B404", "B405", "B406", "B407", "B408", "B409", "B410", "B411", "B412", "B413"}
ERROR_HANDLING = {"B110", "B112"}  # try/except/pass, try/except/continue
# Bandit reports yaml.load as CWE-20; the real weakness class is unsafe deserialisation.
CWE_OVERRIDE = {"B506": 502}
SEVERITY_OVERRIDE = {"B506": Severity.MAJOR}


def normalise(raw: dict, repo_root: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors = [f"bandit: {e.get('filename')}: {e.get('reason')}" for e in raw.get("errors", [])]
    for r in raw.get("results", []):
        rule = r["test_id"]
        if rule in SKIP:
            continue
        try:
            rel = relative_to_repo(repo_root, r["filename"])
        except PathOutsideWorkspace as e:
            errors.append(str(e))
            continue
        cwe = CWE_OVERRIDE.get(rule) or parse_cwe((r.get("issue_cwe") or {}).get("id"))
        if rule in ERROR_HANDLING:
            category, severity = Category.ERROR, Severity.MINOR
        else:
            category = Category.VULNERABILITY
            severity = SEVERITY_OVERRIDE.get(rule) or severity_for(LEVEL[r["issue_severity"]], cwe)
        lines = r.get("line_range") or [r["line_number"]]
        f = make_finding(
            tool="bandit",
            repo_root=repo_root,
            rel_path=rel,
            start=min(lines),
            end=max(lines),
            rule_id=rule,
            category=category,
            severity=severity,
            title=f"{r['test_name']}: {r['issue_text']}",
            explanation=f"{r['issue_text']} (Bandit confidence {r['issue_confidence'].lower()})",
            cwe=cwe,
            reference=r.get("more_info"),
        )
        if f:
            findings.append(f)
        else:
            errors.append(f"bandit {rule}: no code at {rel}:{r['line_number']}")
    return findings, errors
