"""Structured output the LLM must return for one file. Converted to common.models.Finding only after
the evidence has been anchored to the real file (the LLM never sets id, path, confidence or validated)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from common.models import Category, Severity


class LlmFinding(BaseModel):
    category: Category
    severity: Severity
    title: str = Field(description="Short title, e.g. 'SQL injection through string-formatted query'")
    start_line: int = Field(ge=1, description="First line of the problem, from the numbered listing")
    end_line: int = Field(ge=1, description="Last line of the problem")
    evidence: str = Field(description="Exact code copied from those lines (without the line-number prefix)")
    explanation: str = Field(description="Why this is a problem and when it is exploitable or fails")
    cwe: str | None = Field(default=None, description="CWE id confirmed with the knowledge tool, e.g. CWE-89")
    owasp: str | None = Field(default=None, description="OWASP 2021 id, e.g. 'A03:2021 Injection'")
    suggested_fix: str = Field(description="Concrete fix, with a short code example when helpful")
    source_citation: str | None = Field(default=None, description="Knowledge-base passage used, if any")


class FileReview(BaseModel):
    findings: list[LlmFinding] = Field(default_factory=list)
