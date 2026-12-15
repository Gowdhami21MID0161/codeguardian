"""Phase 13: every case of the 10-PR set gets its expected gate decision from the analysers alone."""

import asyncio
import os

import pytest

from common.config import Settings
from common.models import Finding
from evaluation.pr_set import CASES
from services.pr_gate_agent.policy import Decision, decide
from services.scanner_agent.toolbox import LocalToolbox

pytestmark = pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")


@pytest.mark.parametrize("case", CASES, ids=[c.slug for c in CASES])
def test_static_gate_matches_expected(tmp_path, case):
    src = tmp_path / "src" / "pr"
    src.mkdir(parents=True)
    for rel, text in case.files.items():
        (src / rel).write_text(text, encoding="utf-8")
    s = Settings(_env_file=None, repo_work_root=str(tmp_path / "w"), repo_allow_local=True,
                 repo_local_source_root=str(tmp_path / "src"))  # fmt: skip
    tb = LocalToolbox(s)
    asyncio.run(tb.clone_repo(str(src), "main", "pr"))
    static = asyncio.run(tb.run_all("pr"))
    assert static["ok"], static
    findings = [Finding.model_validate(f).model_copy(update={"validated": True}) for f in static["findings"]]
    gate = decide(findings, report_approved=True, scan_complete=True)
    expected = Decision.BLOCK if case.expected == "block" else None
    if expected:
        assert gate.decision == Decision.BLOCK, [(f.rule_id, f.severity, f.category) for f in findings]
    else:
        assert gate.decision != Decision.BLOCK, [(f.rule_id, f.severity, f.category) for f in findings]
