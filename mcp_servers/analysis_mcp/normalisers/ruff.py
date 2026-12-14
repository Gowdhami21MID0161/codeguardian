"""Ruff JSON -> Finding (bugs, errors and code smells; security rules are left to Bandit/Semgrep)."""

from __future__ import annotations

from pathlib import Path

from common.models import Category, Finding, Severity
from common.sandbox import PathOutsideWorkspace, relative_to_repo

from .base import make_finding

SELECT = "E,F,W,B,C90,PLR,PLW,ERA"
# Pure style or duplicate signals: not worth a finding.
SKIP = {"E501", "W291", "W292", "W293", "W391", "PLR0917", "E402"}

EXACT: dict[str, tuple[Category, Severity]] = {
    "B006": (Category.BUG, Severity.MAJOR),  # mutable default argument
    "B008": (Category.BUG, Severity.MAJOR),
    "E722": (Category.ERROR, Severity.MINOR),  # bare except
    "B001": (Category.ERROR, Severity.MINOR),
    "PLW1510": (Category.BUG, Severity.MINOR),  # subprocess.run without check
    "F821": (Category.ERROR, Severity.MAJOR),  # undefined name -> NameError at runtime
    "F822": (Category.ERROR, Severity.MAJOR),
    "F632": (Category.BUG, Severity.MAJOR),  # `is` with a literal
    "F811": (Category.CODE_SMELL, Severity.INFO),
}
PREFIX: list[tuple[str, tuple[Category, Severity]]] = [
    ("E9", (Category.ERROR, Severity.MAJOR)),  # syntax / IO errors
    ("F4", (Category.CODE_SMELL, Severity.INFO)),  # unused imports
    ("F8", (Category.CODE_SMELL, Severity.INFO)),  # unused variables
    ("F", (Category.BUG, Severity.MINOR)),
    ("B", (Category.BUG, Severity.MINOR)),
    ("PLW", (Category.BUG, Severity.MINOR)),
    ("C90", (Category.CODE_SMELL, Severity.INFO)),  # complexity
    ("PLR", (Category.CODE_SMELL, Severity.INFO)),  # too many args / branches / magic values
    ("ERA", (Category.CODE_SMELL, Severity.INFO)),  # commented-out code
    ("E", (Category.CODE_SMELL, Severity.INFO)),
    ("W", (Category.CODE_SMELL, Severity.INFO)),
]


def classify(code: str) -> tuple[Category, Severity]:
    if code in EXACT:
        return EXACT[code]
    for prefix, result in PREFIX:
        if code.startswith(prefix):
            return result
    return Category.CODE_SMELL, Severity.INFO


def normalise(raw: list, repo_root: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    for r in raw:
        code = r.get("code") or "syntax-error"
        if code in SKIP:
            continue
        try:
            rel = relative_to_repo(repo_root, r["filename"])
        except PathOutsideWorkspace as e:
            errors.append(str(e))
            continue
        category, severity = classify(code)
        f = make_finding(
            tool="ruff",
            repo_root=repo_root,
            rel_path=rel,
            start=r["location"]["row"],
            end=r["end_location"]["row"],
            rule_id=code,
            category=category,
            severity=severity,
            title=f"{r.get('name') or code}: {r['message']}",
            explanation=r["message"],
            reference=r.get("url"),
        )
        if f:
            findings.append(f)
    return findings, errors
