"""Runs the real analysers on the seeded repo (skipped when a tool is not installed)."""

import csv
import os
from pathlib import Path

import pytest

from common.config import Settings
from common.models import Finding
from mcp_servers.analysis_mcp.tools import AnalysisTools, ToolFailed, _exe
from mcp_servers.repo_mcp.tools import RepoTools

ROOT = Path(__file__).resolve().parent.parent


TOOLS_DIR = Settings(_env_file=None).analysis_tools_dir


def _have(name: str, configured: str | None = None) -> bool:
    try:
        _exe(name, configured, TOOLS_DIR)
        return True
    except ToolFailed:
        return False


GITLEAKS = os.environ.get("GITLEAKS_BIN", "gitleaks")
pytestmark = pytest.mark.skipif(
    not all(_have(t) for t in ("bandit", "ruff", "pip-audit")) or not _have("gitleaks", GITLEAKS),
    reason="static-analysis tools not installed",
)


@pytest.fixture(scope="module")
def results(tmp_path_factory) -> dict:
    s = Settings(
        _env_file=None,
        repo_work_root=str(tmp_path_factory.mktemp("work")),
        repo_allow_local=True,
        repo_local_source_root=str(ROOT / "evaluation"),
        gitleaks_bin=GITLEAKS,
    )
    RepoTools(s).clone_repo(str(ROOT / "evaluation" / "seeded_repo"), name="seeded")
    a = AnalysisTools(s)
    tools = ["bandit", "linter", "dependency_audit", "secret_scan"]
    if _have("semgrep"):  # semgrep downloads its ruleset, so it also needs network access
        tools.append("semgrep")
    return {t: getattr(a, f"run_{t}")("seeded") for t in tools}


def test_all_tools_ok_and_schema_valid(results):
    for name, r in results.items():
        assert r["ok"], (name, r["errors"])
        for f in r["findings"]:
            Finding.model_validate(f)


def test_static_tools_cover_seeded_vulnerabilities(results):
    found = [Finding.model_validate(f) for r in results.values() for f in r["findings"]]
    truth = list(csv.DictReader((ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8")))
    vulns = [t for t in truth if t["category"] == "vulnerability" and t["severity"] in ("critical", "major")]

    def hit(t):
        lo, hi = int(t["start_line"]), int(t["end_line"])
        return any(f.file_path == t["file"] and f.start_line <= hi and f.end_line >= lo for f in found)

    missed = [t["id"] for t in vulns if not hit(t)]
    # Static tools alone must find >= 90% of seeded critical/major vulnerabilities (spec target for vulns).
    assert len(missed) <= len(vulns) * 0.1, f"missed: {missed}"


def test_secrets_never_leak(results):
    blob = str(results["secret_scan"]) + str(results["bandit"])
    for raw in (
        "AKIA4XQ7RZ2M9KD3PLWT",  # gitleaks:allow (fake test value)
        "ghp_9fK2mQ7xL4vR8tN3wZ6pB1cY5hJ0dS7aE2gU",  # gitleaks:allow (fake test value)
        "Sup3rS3cret!2024",
    ):
        assert raw not in blob
