"""Spec gaps closed after Phase 14: full report (section 7) in Markdown/HTML/PDF, model deny-list
(section 9), semantic memory (section 4.5), report formats over the API."""

import os
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from common.denylist import llm_denied
from common.llm import untrusted
from common.models import Finding
from memory.semantic import InMemorySemantic, doc_id
from services.report_agent.render import ReportContext, build_document, render_all, to_markdown
from services.report_agent.report import AppendixItem, Report, summarise


def _f(
    i, sev="critical", cat="vulnerability", path="app/db/users.py", rule="bandit:B608", cwe="CWE-89", **kw
):
    return Finding(id=f"f{i}", category=cat, severity=sev, title=f"issue {i}", file_path=path, start_line=10 + i,
                   end_line=10 + i, evidence=kw.pop("evidence", f"query = '...' % name{i}"), explanation="why",
                   suggested_fix="use parameters", rule_id=rule, cwe=cwe, validated=True, confidence=0.9, **kw)  # fmt: skip


def _report(findings) -> Report:
    return Report(scan_id="scan-1", repo="o/r", ref="main", generated_at=datetime.now(UTC), attempt=1,
                  scan_complete=True, executive_summary="Summary.", summary=summarise(findings), findings=findings,
                  suppressed=[AppendixItem(id="s1", title="old FP", file_path="a.py", start_line=3,
                                           reason="false positive (dev1, 2026-12-14)")])  # fmt: skip


FINDINGS = [
    _f(1),
    _f(2, "minor", "code_smell", "app/util.py", "ruff:E501", None),
    _f(3, "major", "vulnerability", "app/config.py", "gitleaks:aws-access-token", "CWE-798",
       evidence='AWS_KEY = "AKIAZ7Q2MXRH4TLKWB6D"'),  # gitleaks:allow
    _f(4, "major", "vulnerability", "requirements.txt", "pip-audit:PYSEC-1", "CWE-1395"),
]  # fmt: skip


# ------------------------------------------------------------------ report (spec section 7)
def test_report_has_every_spec_section():
    md = to_markdown(build_document(_report(FINDINGS), ReportContext(files_scanned=12, commit="abc123")))
    for h in ("1. Executive summary", "2. Scope and method", "3. Findings overview", "4. Detailed findings",
              "5. Suppressed findings", "6. Dependency and secret scan", "7. Code quality", "8. Recommendations",
              "9. Validation record", "Appendix"):  # fmt: skip
        assert f"## {h}" in md, h
    assert "Commit:** abc123" in md and "Overall risk:** Critical" in md and "Top risky files" in md
    assert "CG-0001" in md and "app/db/users.py:11-11" in md and "old FP" in md
    assert "Fix first (3)" in md and "Backlog (1)" in md


def test_secrets_are_masked_in_every_format():
    out = render_all(_report(FINDINGS))
    for fmt in ("md", "html"):
        assert "AKIAZ7Q2MXRH4TLKWB6D" not in out[fmt], fmt  # gitleaks:allow
    assert out["pdf"][:5] == b"%PDF-" and b"AKIAZ7Q2MXRH4TLKWB6D" not in out["pdf"]  # gitleaks:allow
    assert "<h2>6. Dependency and secret scan</h2>" in out["html"] and "<script" not in out["html"]


def test_html_escapes_repository_content():
    f = _f(9, evidence="<script>alert(1)</script>")
    html = render_all(_report([f]))["html"]
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html


# ------------------------------------------------------------------ deny-list (spec section 9)
@pytest.mark.parametrize("path", [".env", "config/.env.prod", "keys/server.pem", "id_rsa", "data/customers.csv",
                                  "app/secrets.py", "db/prod.sqlite3", "deploy/terraform.tfstate"])  # fmt: skip
def test_denied_files_never_reach_a_prompt(path):
    assert llm_denied(path, "")
    wrapped = untrusted(path, "1: API_KEY = 'real-value'")
    assert "real-value" not in wrapped and "withheld" in wrapped


@pytest.mark.parametrize("path", ["app/db/users.py", "app/views.py", "README.md", "requirements.txt"])
def test_normal_code_is_visible(path):
    assert not llm_denied(path, "")
    assert "x = 1" in untrusted(path, "1: x = 1")


def test_extra_deny_globs():
    assert llm_denied("app/payroll/rules.py", "*/payroll/*") and not llm_denied("app/rules.py", "*/payroll/*")


# ------------------------------------------------------------------ semantic memory (spec 4.5)
def test_semantic_memory_remembers_and_finds_similar():
    m = InMemorySemantic()
    assert m.remember("o/r", "scan-1", FINDINGS) == 4
    m.remember("o/r", "scan-2", FINDINGS[:1])  # re-scan updates, does not duplicate
    assert len(m.docs) == 4 and m.docs[doc_id("o/r", FINDINGS[0])]["scan_id"] == "scan-2"
    hits = m.similar("CWE-89 query name1", k=2)
    assert hits and hits[0]["title"] == "issue 1" and hits[0]["suggested_fix"] == "use parameters"
    assert m.similar("issue", repo="other/repo") == []
    assert all("AKIA" not in d["content"] for d in m.docs.values())  # masked before embedding


# ------------------------------------------------------------------ API formats + similarity
@pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")
def test_report_formats_and_similarity_over_api(tmp_path):
    from tests.test_orchestrator import make_client, start, wait

    with make_client(tmp_path, semantic_memory="memory") as c:
        sid = start(c)
        assert wait(c, sid)["status"] == "approved"
        html = c.get(f"/scans/{sid}/report?format=html")
        pdf = c.get(f"/scans/{sid}/report?format=pdf")
        md = c.get(f"/scans/{sid}/report?format=md")
        assert html.status_code == 200 and "9. Validation record" in html.text
        assert "would decide" in html.text and "BLOCK" in html.text  # full scan: gate preview
        assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-"
        assert "## 8. Recommendations" in md.text
        sim = c.get("/memory/similar", params={"q": "SQL injection string formatting"}).json()
        assert sim["backend"] == "memory" and sim["results"], sim
        files = {p.suffix for p in (tmp_path / "reports").rglob(f"{sid}.*")}
        assert {".json", ".md", ".html", ".pdf"} <= files


# ------------------------------------------------------------------ restart safety (fail closed)
@pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")
def test_scan_orphaned_by_a_restart_is_reported_failed(tmp_path):
    import time

    from tests.test_orchestrator import make_client, start, wait

    with make_client(tmp_path) as c:
        sid = start(c)
        wait(c, sid)
        o = c.app.state.orch
        cfg = o.config(sid)

        async def orphan(deadline):  # as if another orchestrator process had been running it
            await o.graph.aupdate_state(cfg, {"status": "running", "deadline": deadline})
            o.tasks.pop(sid, None)

        c.portal.call(orphan, time.time() + 600)
        assert c.get(f"/scans/{sid}").json()["status"] == "running"  # still within its time budget
        c.portal.call(orphan, time.time() - 120)
        s = c.get(f"/scans/{sid}").json()
        assert s["status"] == "failed" and any("restarted" in e for e in s["errors"])


# ------------------------------------------------------------------ web app: demo samples + signed report links
@pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")
def test_samples_scan_and_signed_report_links(tmp_path):
    from tests.test_orchestrator import make_client, wait

    with make_client(tmp_path, upload_enabled=True, upload_root=str(tmp_path / "up")) as c:
        listed = c.get("/samples").json()
        names = {s["name"] for s in listed["samples"]}
        assert listed["enabled"] and {"seeded-app", "clean-library", "leaked-keys"} <= names
        assert all(s["expected"] in ("block", "approve", "approve_with_warnings") for s in listed["samples"])
        assert c.post("/scans/sample/..%2Fsecrets").status_code in (404, 422)  # name pattern: no traversal
        assert c.post("/scans/sample/no-such-sample").status_code == 404

        z = c.get("/samples/clean-library.zip")
        assert (
            z.status_code == 200
            and z.content[:2] == b"PK"
            and "attachment" in z.headers["content-disposition"]
        )

        sid = c.post("/scans/sample/clean-library").json()["scan_id"]
        s = wait(c, sid)
        assert (
            s["status"] == "approved"
            and s["pipeline"]["files"] >= 2
            and s["pipeline"]["static_findings"] >= 0
        )
        assert s["gate_preview"]["decision"] == "approve"

        link = c.get(f"/scans/{sid}/report/link?format=pdf").json()
        plain = TestClient(c.app)  # no identity header: the signature is the authorisation
        r = plain.get(link["download"])
        assert (
            r.status_code == 200
            and r.content[:5] == b"%PDF-"
            and r.headers["content-disposition"].startswith("attachment")
        )
        html = plain.get(c.get(f"/scans/{sid}/report/link?format=html").json()["view"])
        assert html.status_code == 200 and "default-src 'none'" in html.headers["content-security-policy"]
        assert (
            plain.get(link["download"].replace("format", "x").replace(".pdf?", ".html?")).status_code == 403
        )  # sig is per format
        forged = link["download"].split("sig=")[0] + "sig=" + "0" * 64 + "&download=1"
        assert plain.get(forged).status_code == 403
        assert plain.get(f"/scans/{sid}/report").status_code == 401  # normal API still needs a caller

    with make_client(tmp_path) as c:  # uploads off (the default, and Azure): no samples
        assert c.get("/samples").json() == {"samples": [], "enabled": False}
        assert c.post("/scans/sample/clean-library").status_code == 403
