"""pip-audit JSON -> Finding (one finding per vulnerable package, pointing at its requirements line)."""

from __future__ import annotations

import re
from pathlib import Path

from common.models import Category, Finding, Severity

from .base import make_finding


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _line_of(req_file: Path, package: str) -> int | None:
    for no, line in enumerate(req_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and _norm(m.group(1)) == _norm(package):
            return no
    return None


def normalise(raw: dict, repo_root: Path, req_rel: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    req_file = repo_root / req_rel
    for dep in raw.get("dependencies", []):
        if dep.get("skip_reason"):
            errors.append(f"pip-audit skipped {dep['name']}: {dep['skip_reason']}")
            continue
        vulns = {v["id"]: v for v in dep.get("vulns", [])}  # pip-audit repeats entries
        if not vulns:
            continue
        line = _line_of(req_file, dep["name"])
        if line is None:
            errors.append(f"pip-audit: {dep['name']} not found in {req_rel}")
            continue
        ids = []
        fixes: set[str] = set()
        for v in vulns.values():
            cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
            ids.append(cves[0] if cves else v["id"])
            fixes.update(v.get("fix_versions", []))
        ids = sorted(set(ids))
        fix_to = (
            min(fixes, key=lambda s: [int(p) if p.isdigit() else 0 for p in s.split(".")]) if fixes else None
        )
        f = make_finding(
            tool="pip-audit",
            repo_root=repo_root,
            rel_path=req_rel,
            start=line,
            end=line,
            rule_id=_norm(dep["name"]),
            category=Category.VULNERABILITY,
            severity=Severity.MAJOR,
            title=f"Vulnerable dependency {dep['name']} {dep['version']} ({', '.join(ids[:3])})",
            explanation=(
                f"{dep['name']} {dep['version']} has {len(ids)} known vulnerabilities: {', '.join(ids)}. "
                f"{next(iter(vulns.values())).get('description', '')[:300]}"
            ),
            cwe=1395,
            fix=(
                f"Upgrade {dep['name']} to {fix_to} or later and pin it."
                if fix_to
                else f"No fixed version published yet for {dep['name']}; replace or isolate it."
            ),
        )
        if f:
            findings.append(f)
    return findings, errors
