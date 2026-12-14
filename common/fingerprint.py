"""Stable finding fingerprint (spec Phase 7): rule id + file path + hash of the normalised snippet.

Line numbers are left out on purpose so a finding keeps its identity when code above it moves.
Used by feedback memory (false positive / accepted risk) and new/existing/fixed tracking.
"""

from __future__ import annotations

import hashlib
import re

from common.models import Finding


def normalise_snippet(code: str) -> str:
    return re.sub(r"\s+", " ", code).strip()


def fingerprint(f: Finding) -> str:
    rule = f.rule_id or f.cwe or f.category.value
    if rule.startswith("llm:"):
        # neither the prompt version nor the category (the validator may correct it) changes the identity
        rule = f"llm:{f.cwe or '-'}"
    raw = f"{rule}|{f.file_path}|{normalise_snippet(f.evidence)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]
