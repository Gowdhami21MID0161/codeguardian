from pathlib import Path

import pytest

from common.models import Category, Finding, Severity
from mcp_servers.analysis_mcp.normalisers import bandit, gitleaks, pip_audit, ruff, semgrep
from mcp_servers.analysis_mcp.normalisers.base import mask_secret, parse_cwe, severity_for


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text(
        "import os\n"
        "def q(name, cur):\n"
        "    cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % name)\n"
        'TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n'  # gitleaks:allow (fake test value)
        "def f(x=[]):\n"
        "    return x\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("Flask==2.0.1\nPyYAML==5.3.1\n")
    return tmp_path


# ------------------------------------------------------------------ severity table (spec 4.3)
@pytest.mark.parametrize(
    "level,cwe,expected",
    [
        (Severity.MINOR, 89, Severity.CRITICAL),  # SQL injection always critical
        (Severity.MINOR, 78, Severity.CRITICAL),
        (Severity.MINOR, 798, Severity.CRITICAL),  # hard-coded secret
        (Severity.MINOR, 327, Severity.MAJOR),  # weak crypto
        (Severity.MAJOR, None, Severity.MAJOR),  # never lowered
        (Severity.INFO, 999, Severity.INFO),
    ],
)
def test_severity_for(level, cwe, expected):
    assert severity_for(level, cwe) is expected


@pytest.mark.parametrize(
    "value,expected", [(89, 89), ("CWE-89", 89), (["CWE-78: OS Command"], 78), (None, None)]
)
def test_parse_cwe(value, expected):
    assert parse_cwe(value) == expected


def test_mask_secret():
    assert mask_secret('K = "abcdef123"') == 'K = "abc****"'
    assert mask_secret("token ghp_xyz123", "ghp_xyz123") == "token ghp****"


# ------------------------------------------------------------------ per tool
def test_bandit(repo):
    raw = {
        "errors": [],
        "results": [
            {  # import warning: dropped as noise
                "test_id": "B404", "test_name": "blacklist", "issue_text": "subprocess import",
                "issue_severity": "LOW", "issue_confidence": "HIGH", "issue_cwe": {"id": 78},
                "filename": "./app/db.py", "line_number": 1, "line_range": [1],
            },
            {
                "test_id": "B608", "test_name": "hardcoded_sql_expressions", "issue_text": "Possible SQL injection",
                "issue_severity": "MEDIUM", "issue_confidence": "MEDIUM", "issue_cwe": {"id": 89},
                "filename": "./app/db.py", "line_number": 3, "line_range": [3], "more_info": "https://x",
            },
            {  # line that does not exist: must be dropped, never invented
                "test_id": "B105", "test_name": "hardcoded_password_string", "issue_text": "pw",
                "issue_severity": "LOW", "issue_confidence": "MEDIUM", "issue_cwe": {"id": 259},
                "filename": "./app/db.py", "line_number": 999, "line_range": [999],
            },
        ],
    }  # fmt: skip
    findings, errors = bandit.normalise(raw, repo)
    assert len(findings) == 1
    f = findings[0]
    assert (f.severity, f.category, f.cwe, f.owasp) == (
        Severity.CRITICAL,
        Category.VULNERABILITY,
        "CWE-89",
        "A03:2021 Injection",
    )
    assert f.file_path == "app/db.py" and "SELECT" in f.evidence and f.rule_id == "bandit:B608"
    assert any("999" in e for e in errors)


def test_gitleaks_masks_secret(repo):
    secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"  # gitleaks:allow (fake test value)
    raw = [{"RuleID": "github-pat", "Description": "GitHub PAT", "File": "app/db.py",
            "StartLine": 4, "EndLine": 4, "Secret": secret, "Match": secret}]  # fmt: skip
    (f,), _ = gitleaks.normalise(raw, repo)
    assert f.severity is Severity.CRITICAL and f.cwe == "CWE-798"
    assert secret not in f.model_dump_json() and "ghp****" in f.evidence


def test_ruff(repo):
    base = {"end_location": {"row": 5, "column": 1}, "location": {"row": 5, "column": 1}, "url": None}
    raw = [
        {**base, "code": "B006", "name": "mutable-argument-default", "message": "Do not use mutable defaults",
         "filename": str(repo / "app" / "db.py")},
        {**base, "code": "E501", "name": "line-too-long", "message": "long", "filename": str(repo / "app" / "db.py")},
        {**base, "code": "F401", "name": "unused-import", "message": "os imported but unused",
         "location": {"row": 1, "column": 1}, "end_location": {"row": 1, "column": 9},
         "filename": str(repo / "app" / "db.py")},
    ]  # fmt: skip
    findings, _ = ruff.normalise(raw, repo)
    got = {(f.rule_id, f.category, f.severity) for f in findings}
    assert got == {
        ("ruff:B006", Category.BUG, Severity.MAJOR),
        ("ruff:F401", Category.CODE_SMELL, Severity.INFO),
    }


def test_pip_audit_dedupes_and_points_at_line(repo):
    vuln = {
        "id": "PYSEC-2021-142",
        "fix_versions": ["5.4"],
        "aliases": ["CVE-2020-14343"],
        "description": "RCE",
    }
    raw = {"dependencies": [{"name": "pyyaml", "version": "5.3.1", "vulns": [vuln, vuln]},
                            {"name": "flask", "version": "2.0.1", "vulns": []}]}  # fmt: skip
    (f,), errors = pip_audit.normalise(raw, repo, "requirements.txt")
    assert f.start_line == 2 and f.evidence == "PyYAML==5.3.1"
    assert "CVE-2020-14343" in f.title and "5.4" in f.suggested_fix and f.severity is Severity.MAJOR
    assert not errors


def test_semgrep(repo):
    raw = {"errors": [], "results": [{
        "check_id": "python.lang.security.audit.formatted-sql-query", "path": "app/db.py",
        "start": {"line": 3}, "end": {"line": 3},
        "extra": {"severity": "WARNING", "message": "Formatted SQL query",
                  "metadata": {"cwe": ["CWE-89: SQL Injection"], "owasp": ["A01:2017 - Injection", "A03:2021 - Injection"],
                               "category": "security", "references": ["https://x"]}},
    }]}  # fmt: skip
    (f,), _ = semgrep.normalise(raw, repo)
    assert f.severity is Severity.CRITICAL and f.owasp == "A03:2021 Injection" and f.cwe == "CWE-89"


def test_every_normalised_finding_is_schema_valid(repo):
    raw = [
        {
            "RuleID": "r",
            "Description": "d",
            "File": "app/db.py",
            "StartLine": 4,
            "EndLine": 4,
            "Secret": "ghp_a",
        }
    ]
    findings, _ = gitleaks.normalise(raw, repo)
    for f in findings:
        Finding.model_validate_json(f.model_dump_json())


def test_non_secret_tool_finding_on_a_token_line_is_masked(repo):
    """Regression (live scan): a Ruff hit on a line holding a token kept the raw value in its evidence,
    so the report validator rejected every rebuild with unmasked_secret and the scan failed closed."""
    from common.evidence import evidence_at
    from common.logging import mask_secrets

    loc = {"location": {"row": 4, "column": 1}, "end_location": {"row": 4, "column": 60}, "url": None}
    raw = [
        {
            **loc,
            "code": "N816",
            "name": "mixed-case",
            "message": "naming",
            "filename": str(repo / "app" / "db.py"),
        }
    ]
    findings, _ = ruff.normalise(raw, repo)
    assert len(findings) == 1
    f = findings[0]
    assert "ghp_abcdefghij" not in f.evidence and mask_secrets(f.evidence) == f.evidence
    lines = (repo / "app" / "db.py").read_text(encoding="utf-8").splitlines()
    assert evidence_at(lines, f.start_line, f.end_line, f.evidence)  # masked evidence still anchors
