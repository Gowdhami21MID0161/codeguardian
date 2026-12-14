import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from common.models import Category, Finding, Severity

SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "sample_finding.json").read_text(encoding="utf-8"))


def make(**overrides) -> dict:
    return {**SAMPLE, **overrides}


def test_sample_finding_validates():
    f = Finding.model_validate(SAMPLE)
    assert f.category is Category.VULNERABILITY
    assert f.severity is Severity.CRITICAL
    assert f.cwe == "CWE-89"


def test_round_trip_json():
    f = Finding.model_validate(SAMPLE)
    assert Finding.model_validate_json(f.model_dump_json()) == f


def test_defaults_for_unvalidated_candidate():
    data = make()
    for key in ("confidence", "validated", "rule_id", "cwe", "owasp"):
        data.pop(key)
    f = Finding.model_validate(data)
    assert f.confidence == 0.0 and f.validated is False and f.cwe is None


def test_windows_path_normalised():
    assert Finding.model_validate(make(file_path="app\\db\\users.py")).file_path == "app/db/users.py"


@pytest.mark.parametrize(
    "overrides",
    [
        {"category": "style"},  # unknown category
        {"severity": "high"},  # unknown severity
        {"start_line": 0},
        {"start_line": 50, "end_line": 40},  # inverted range
        {"evidence": ""},  # every finding must quote code
        {"suggested_fix": "   "},
        {"cwe": "89"},
        {"cwe": "CWE-ABC"},
        {"owasp": "Injection"},
        {"confidence": 1.5},
        {"file_path": "/etc/passwd"},
        {"file_path": "../secrets.txt"},
        {"file_path": "C:/Windows/win.ini"},
        {"extra_field": "x"},  # schema is closed
    ],
)
def test_invalid_findings_rejected(overrides):
    with pytest.raises(ValidationError):
        Finding.model_validate(make(**overrides))


def test_missing_required_field_rejected():
    data = make()
    data.pop("file_path")
    with pytest.raises(ValidationError):
        Finding.model_validate(data)
