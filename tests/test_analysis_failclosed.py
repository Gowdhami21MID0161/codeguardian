"""A tool that scans nothing, crashes, or returns garbage must report ok=False (fail closed)."""

import json
from pathlib import Path

import pytest

from common.config import Settings
from mcp_servers.analysis_mcp import tools as analysis
from mcp_servers.analysis_mcp.tools import AnalysisTools, ToolFailed


@pytest.fixture
def at(tmp_path: Path, monkeypatch) -> AnalysisTools:
    repo = tmp_path / "work" / "r"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(analysis, "_exe", lambda *a, **k: "tool")
    return AnalysisTools(Settings(_env_file=None, repo_work_root=str(tmp_path / "work")))


def test_semgrep_zero_files_scanned_fails_closed(at, monkeypatch):
    empty = {"results": [], "errors": [], "paths": {"scanned": []}}
    monkeypatch.setattr(AnalysisTools, "_run", lambda self, *a, **k: json.dumps(empty))
    r = at.run_semgrep("r")
    assert r["ok"] is False and "0 files" in r["errors"][0]


def test_tool_crash_fails_closed(at, monkeypatch):
    def boom(self, *a, **k):
        raise ToolFailed("exit 2: crashed")

    monkeypatch.setattr(AnalysisTools, "_run", boom)
    r = at.run_bandit("r")
    assert r["ok"] is False and r["findings"] == []


def test_garbage_output_fails_closed(at, monkeypatch):
    monkeypatch.setattr(AnalysisTools, "_run", lambda self, *a, **k: "not json")
    assert at.run_linter("r")["ok"] is False


def test_run_all_not_ok_if_any_tool_fails(at, monkeypatch):
    monkeypatch.setattr(AnalysisTools, "_run", lambda self, *a, **k: "not json")
    assert at.run_all("r")["ok"] is False
