"""Gitleaks JSON -> Finding. The raw secret is masked and never returned."""

from __future__ import annotations

from pathlib import Path

from common.models import Category, Finding, Severity
from common.sandbox import PathOutsideWorkspace, relative_to_repo

from .base import make_finding


def normalise(raw: list, repo_root: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    for r in raw or []:
        try:
            rel = relative_to_repo(repo_root, r["File"])
        except PathOutsideWorkspace as e:
            errors.append(str(e))
            continue
        f = make_finding(
            tool="gitleaks",
            repo_root=repo_root,
            rel_path=rel,
            start=r["StartLine"],
            end=r["EndLine"],
            rule_id=r["RuleID"],
            category=Category.VULNERABILITY,
            severity=Severity.CRITICAL,
            title=f"Hard-coded secret ({r['RuleID']})",
            explanation=(
                f"{r.get('Description', 'Secret detected')} Anyone with read access to the code "
                "can use it; treat it as compromised."
            ),
            cwe=798,
            secret=r.get("Secret") or None,
        )
        if f:
            findings.append(f)
    return findings, errors
