"""The single finding schema exchanged by every agent (spec section 4.2).

Validation here is deliberately strict: a finding that cannot point at real code with a
well-formed reference is rejected before it reaches a report or the PR gate.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CWE_RE = re.compile(r"^CWE-\d{1,5}$")
OWASP_RE = re.compile(r"^A\d{2}:\d{4}(\s.+)?$")  # e.g. "A03:2021" or "A03:2021 Injection"


class Category(StrEnum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


# One definition, shared by every prompt that assigns or checks a category (spec section 2 / 4.2).
CATEGORY_GUIDE = """Categories (pick by the CONSEQUENCE of the problem, not by how minor it is):
- vulnerability: a security weakness an attacker or a misconfiguration can exploit - injection, hard-coded
  secret, weak crypto, unsafe deserialisation, path traversal, debug mode / insecure setting enabled,
  vulnerable dependency.
- bug: code that does the wrong thing at runtime on a normal path - wrong result, crash, mutable default
  shared between calls, resource that is never released (e.g. a connection never closed).
- error: wrong error handling - bare/broad except that swallows errors, errors ignored or hidden, missing
  handling of a failure that will happen.
- code_smell: maintainability only, behaviour is correct - unused import/variable, unreachable or
  commented-out code, poor naming, magic numbers, duplication, too many parameters, long or deeply nested
  functions, global mutable state."""


class Severity(StrEnum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(min_length=1)
    category: Category
    severity: Severity
    title: str = Field(min_length=1)
    file_path: str = Field(min_length=1, description="Path relative to the repository root")
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(min_length=1, description="Exact code snippet from the repo")
    explanation: str = Field(min_length=1)
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str = Field(min_length=1)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)  # set by Code Validation Agent
    validated: bool = False

    @field_validator("file_path")
    @classmethod
    def _relative_path(cls, v: str) -> str:
        v = v.replace("\\", "/")
        if v.startswith("/") or re.match(r"^[A-Za-z]:", v) or ".." in v.split("/"):
            raise ValueError("file_path must be relative to the repository root, without '..'")
        return v

    @field_validator("cwe")
    @classmethod
    def _cwe_format(cls, v: str | None) -> str | None:
        if v is not None and not CWE_RE.match(v):
            raise ValueError("cwe must look like 'CWE-89'")
        return v

    @field_validator("owasp")
    @classmethod
    def _owasp_format(cls, v: str | None) -> str | None:
        if v is not None and not OWASP_RE.match(v):
            raise ValueError("owasp must look like 'A03:2021' or 'A03:2021 Injection'")
        return v

    @model_validator(mode="after")
    def _line_range(self) -> Finding:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self
