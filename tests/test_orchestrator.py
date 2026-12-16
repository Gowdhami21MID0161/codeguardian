"""End-to-end through the API: real graph, real analysers on the seeded repo, in-memory Cosmos stand-in.
LLM steps are off (or faked) so these run offline."""

import os
import time

import pytest
from fastapi.testclient import TestClient

from common.config import ROOT, Settings
from common.models import Finding
from services.orchestrator.app import create_app
from services.orchestrator.graph import Deps
from services.orchestrator.sinks import LocalReportSink
from services.pr_gate_agent.policy import Decision, Override, apply_override, decide
from services.scanner_agent.schemas import FileReview, LlmFinding

pytestmark = pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")
USER = {"X-User": "dev1"}
TERMINAL = {"approved", "passed", "blocked", "overridden", "failed", "awaiting_review"}


def settings(tmp_path, **kw) -> Settings:
    base = dict(_env_file=None, repo_work_root=str(tmp_path / "work"), repo_allow_local=True,
                repo_local_source_root=str(ROOT / "evaluation"), memory_backend="memory",
                allow_debug_hooks=True, run_timeout_seconds=300, scan_group_size=1)  # fmt: skip
    return Settings(**{**base, **kw})


def make_client(tmp_path, reviewer=None, analysis=None, **kw):
    s = settings(tmp_path, **kw)
    sink = LocalReportSink(tmp_path / "reports")

    def deps(settings_, tb, store):
        if analysis is not None:
            tb.analysis = analysis
        return Deps(settings=settings_, toolbox=tb, store=store, sink=sink, reviewer=reviewer, use_llm=False)

    return TestClient(create_app(s, deps), headers={"X-User": "dev"})


def start(c, **body) -> str:
    r = c.post("/scans", json={"repo_url": "local:seeded_repo", **body}, headers=USER)
    assert r.status_code == 202, r.text
    return r.json()["scan_id"]


def wait(c, scan_id, timeout=240) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = c.get(f"/scans/{scan_id}").json()
        if s["status"] in TERMINAL:
            return s
        time.sleep(0.2)
    raise AssertionError(f"scan {scan_id} did not finish: {s}")


# ------------------------------------------------------------------ policy (pure, rule 3)
def _f(sev, cat="vulnerability", validated=True):
    return Finding(id=f"{sev}-{cat}", category=cat, severity=sev, title="t", file_path="a.py", start_line=1,
                   end_line=1, evidence="x", explanation="e", suggested_fix="f", validated=validated,
                   confidence=0.9)  # fmt: skip


@pytest.mark.parametrize(
    "findings, report_ok, complete, expected, fail_closed",
    [
        ([_f("critical")], True, True, Decision.BLOCK, False),
        ([_f("major", "bug")], True, True, Decision.BLOCK, False),
        ([_f("major", "error")], True, True, Decision.BLOCK, False),
        ([_f("major", "code_smell"), _f("minor")], True, True, Decision.APPROVE_WITH_WARNINGS, False),
        ([], True, True, Decision.APPROVE, False),
        ([], False, True, Decision.BLOCK, True),  # report validation failed
        ([], True, False, Decision.BLOCK, True),  # scan incomplete
        ([_f("minor", validated=False)], True, True, Decision.BLOCK, True),  # unvalidated finding
        (None, True, True, Decision.BLOCK, True),
    ],
)
def test_gate_policy(findings, report_ok, complete, expected, fail_closed):
    r = decide(findings, report_approved=report_ok, scan_complete=complete)
    assert r.decision == expected and r.fail_closed == fail_closed


def test_override_rules():
    blocked = decide([_f("critical")], report_approved=True, scan_complete=True)
    o = apply_override(blocked, Override(user="lead", reason="hotfix, tracked in SEC-123"))
    assert o.decision == Decision.APPROVE and o.override.user == "lead" and not o.overridable
    with pytest.raises(ValueError):
        apply_override(o, Override(user="x", reason="second override attempt"))
    with pytest.raises(ValueError):
        apply_override(
            decide([], report_approved=False, scan_complete=True), Override(user="x", reason="force it")
        )
    with pytest.raises(ValueError):
        Override(user="x", reason="ok")  # reason too short


# ------------------------------------------------------------------ API + graph
def test_full_scan_one_call_stored_report(tmp_path):
    """Phase 8 checkpoint part 1: one API call -> stored report."""
    with make_client(tmp_path) as c:
        sid = start(c)
        s = wait(c, sid)
        assert s["status"] == "approved" and s["report_attempts"] == 1 and s["summary"]["total"] == 32
        rep = c.get(f"/scans/{sid}/report").json()
        assert len(rep["findings"]) == 32 and all(f["validated"] for f in rep["findings"])
        assert c.get(f"/scans/{sid}/report?format=md").text.startswith("# CodeGuardian AI report")
        assert (tmp_path / "reports" / "local__seeded_repo" / f"{sid}.json").exists()
        runs = c.get("/repos/local/seeded_repo/runs").json()
        assert runs[0]["id"] == sid and runs[0]["status"] == "approved" and runs[0]["report_url"]
        assert not (tmp_path / "work" / sid).exists()  # workspace cleaned up


def test_corrupt_once_loops_back_then_approves(tmp_path):
    with make_client(tmp_path) as c:
        s = wait(c, start(c, debug_corrupt_report="once"))
        assert s["status"] == "approved" and s["report_attempts"] == 2
        assert not s["verdicts"][0]["approved"] and s["verdicts"][1]["approved"]
        assert any(b.startswith("path_missing") for b in s["verdicts"][0]["blocking"])


def test_corrupt_always_fails_safely(tmp_path):
    """Phase 8 checkpoint part 2: corrupt report -> loops back (2 rebuilds) -> fails closed."""
    with make_client(tmp_path) as c:
        sid = start(c, debug_corrupt_report="always", mode="pr", changed_files=["app/db/users.py"])
        s = wait(c, sid)
        assert s["status"] == "failed" and s["report_attempts"] == 3  # 1 build + MAX_REPORT_RETRIES rebuilds
        assert s["decision"]["decision"] == "block" and s["decision"]["fail_closed"]
        assert c.get(f"/scans/{sid}/report").status_code == 409
        assert (
            c.post(
                f"/scans/{sid}/override",
                json={"approve": True, "reason": "please let it through"},
                headers=USER,
            ).status_code
            == 409
        )  # fail-closed blocks cannot be overridden
        run = c.get(f"/repos/local/seeded_repo/runs/{sid}").json()
        assert run["status"] == "failed" and run["decision"] == "block"


def test_pr_block_then_reviewer_override(tmp_path):
    with make_client(tmp_path) as c:
        sid = start(c, mode="pr", changed_files=["app/db/users.py"])
        s = wait(c, sid)
        assert s["status"] == "awaiting_review" and s["decision"]["decision"] == "block"
        assert s["next"] == ["human_review"]
        rep = c.get(f"/scans/{sid}/report").json()
        assert {f["file_path"] for f in rep["findings"]} == {"app/db/users.py"}  # PR scope only
        r = c.post(f"/scans/{sid}/override", json={"approve": True, "reason": "accepted for hotfix SEC-42"},
                   headers={"X-User": "lead1"})  # fmt: skip
        assert r.status_code == 200 and r.json()["status"] == "overridden"
        run = c.get(f"/repos/local/seeded_repo/runs/{sid}").json()
        assert run["decision"] == "approve" and run["override"]["user"] == "lead1"
        assert "SEC-42" in run["override"]["reason"] and run["override"]["at"]


def test_pr_block_override_declined(tmp_path):
    with make_client(tmp_path) as c:
        sid = start(c, mode="pr", changed_files=["app/db/users.py"])
        wait(c, sid)
        r = c.post(
            f"/scans/{sid}/override", json={"approve": False, "reason": "agree, needs a fix"}, headers=USER
        )
        assert r.json()["status"] == "blocked"


def test_pr_docs_only_is_approved(tmp_path):
    with make_client(tmp_path) as c:
        s = wait(c, start(c, mode="pr", changed_files=["README.md"]))
        assert s["status"] == "passed" and s["decision"]["decision"] == "approve"


class FailingAnalysis:
    def run_all(self, repo):
        return {"ok": False, "by_tool": {"semgrep": {"ok": False, "errors": ["crashed"]}}, "findings": []}


def test_analyser_failure_fails_closed(tmp_path):
    with make_client(tmp_path, analysis=FailingAnalysis()) as c:
        s = wait(c, start(c, mode="pr", changed_files=["app/db/users.py"]))
        assert s["status"] == "failed" and s["decision"]["fail_closed"]
        assert any("static analysis failed" in e for e in s["errors"])


class Reviewer:
    """Fake LLM reviewer: one real finding per file; can fail for one file."""

    def __init__(self, fail_on=None, fail_times=99):
        self.fail_on, self.fail_times, self.seen = fail_on, fail_times, []

    async def review(self, path, prompt):
        self.seen.append(path)
        if path == self.fail_on and self.seen.count(path) <= self.fail_times:
            raise TimeoutError("model timeout")
        line = next(
            ln for ln in prompt.splitlines() if ln[:3].strip(": ").isdigit() and ln.split(": ", 1)[-1].strip()
        )
        no, code = line.split(": ", 1)
        return FileReview(findings=[LlmFinding(category="bug", severity="minor", title=f"llm note {path}",
                                               start_line=int(no), end_line=int(no), evidence=code,
                                               explanation="e", suggested_fix="f")]), {"input": 1}  # fmt: skip


def test_fan_out_reviews_every_group(tmp_path):
    rv = Reviewer()
    with make_client(tmp_path, reviewer=rv) as c:
        sid = start(c)
        s = wait(c, sid)
        assert s["status"] == "approved"
        rep = c.get(f"/scans/{sid}/report").json()
        llm = {f["file_path"] for f in rep["findings"] if f["rule_id"].startswith("llm:")}
        assert len(set(rv.seen)) >= 4 and llm == set(rv.seen)  # one branch per file, all merged


def test_one_failed_branch_fails_the_scan(tmp_path):
    with make_client(tmp_path, reviewer=Reviewer(fail_on="app/db/users.py")) as c:
        s = wait(c, start(c))
        assert s["status"] == "failed" and any("model timeout" in e for e in s["errors"])


def test_one_slow_model_call_is_retried_once(tmp_path):
    rv = Reviewer(fail_on="app/db/users.py", fail_times=1)
    with make_client(tmp_path, reviewer=rv) as c:
        s = wait(c, start(c))
        assert s["status"] == "approved" and not s["errors"]
        assert rv.seen.count("app/db/users.py") == 2  # one retry, then the review counted


def test_time_budget_fails_closed(tmp_path):
    with make_client(tmp_path, run_timeout_seconds=0) as c:
        s = wait(c, start(c, mode="pr", changed_files=["README.md"]))
        assert s["status"] == "failed" and any("time budget" in e for e in s["errors"])


def test_api_input_validation(tmp_path):
    with make_client(tmp_path, allow_debug_hooks=False, repo_allowed_owners="acme") as c:
        post = lambda body, h=USER: c.post("/scans", json=body, headers=h)  # noqa: E731
        assert post({"repo_url": "local:seeded_repo", "debug_corrupt_report": "once"}).status_code == 403
        assert post({"repo_url": "https://github.com/evil/repo"}).status_code == 403
        assert post({"repo_url": "https://gitlab.com/acme/repo"}).status_code == 422
        assert post({"repo_url": "file:///etc"}).status_code == 422
        assert (
            post({"repo_url": "local:seeded_repo", "mode": "pr", "changed_files": ["../x"]}).status_code
            == 422
        )
        assert post({"repo_url": "local:seeded_repo", "changed_files": ["a.py"]}).status_code == 422
        assert post({"repo_url": "local:seeded_repo"}, {"X-User": ""}).status_code == 401
        assert c.get("/scans/scan-000000000000").status_code == 404
        assert c.get("/scans/not-a-scan-id").status_code == 422
        assert c.get("/health").json() == {"status": "ok"}
