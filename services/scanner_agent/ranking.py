"""Rank files by risk so the LLM budget goes to auth, database, file, crypto and subprocess code first."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from common.models import Finding, Severity

PATH_WEIGHTS = {
    r"auth|login|session|token|password|passwd|jwt|oauth|permission|acl": 6,
    r"db|sql|query|repo(sitory)?|model|orm|dao": 5,
    r"upload|file|storage|path|download": 4,
    r"crypt|hash|secret|key|cert|config|settings": 4,
    r"admin|system|shell|cmd|exec|util": 3,
    r"api|view|route|handler|controller|webhook|service": 3,
}
CONTENT_SIGNALS = {
    r"\.execute\(|cursor\.|raw\(|text\(": 4,
    r"subprocess|os\.system|os\.popen|shell\s*=\s*True": 5,
    r"pickle|marshal|yaml\.load|shelve": 5,
    r"\beval\(|\bexec\(|compile\(": 5,
    r"hashlib|md5|sha1|random\.|secrets\.": 3,
    r"\bopen\(|os\.path\.join|send_file|Path\(": 2,
    r"request\.|args\.get|form\[|json\(\)|input\(": 3,
    r"password|token|secret|api_key|credential": 3,
    r"except\s*:|except Exception": 1,
}
SEVERITY_POINTS = {Severity.CRITICAL: 6, Severity.MAJOR: 4, Severity.MINOR: 1, Severity.INFO: 0}
CODE_EXTS = (".py", ".js", ".ts")
TEST_HINT = re.compile(r"(^|/)(tests?|testing|fixtures?)(/|$)|(^|/)test_[^/]+$|_test\.py$")


@dataclass
class RankedFile:
    path: str
    score: int
    reasons: list[str] = field(default_factory=list)


def rank_files(contents: dict[str, str], static_findings: list[Finding]) -> list[RankedFile]:
    """Score each code file; highest first. Deterministic so the same repo always gets the same plan."""
    by_file: dict[str, list[Finding]] = {}
    for f in static_findings:
        by_file.setdefault(f.file_path, []).append(f)

    ranked = []
    for path, text in contents.items():
        if not path.endswith(CODE_EXTS):
            continue
        score, reasons = 0, []
        low = path.lower()
        for pat, w in PATH_WEIGHTS.items():
            if re.search(pat, low):
                score += w
                reasons.append(f"path~{pat.split('|')[0]}")
        for pat, w in CONTENT_SIGNALS.items():
            hits = len(re.findall(pat, text))
            if hits:
                score += w * min(hits, 3)
                reasons.append(f"code~{pat.split('|')[0][:12]}x{hits}")
        static = by_file.get(path, [])
        if static:
            score += sum(SEVERITY_POINTS[f.severity] for f in static)
            reasons.append(f"static findings x{len(static)}")
        if TEST_HINT.search(low):
            score //= 3
            reasons.append("test file")
        if not text.strip() or len(text.strip().splitlines()) <= 2:
            score = 0  # empty __init__.py and the like
        ranked.append(RankedFile(path, score, reasons))
    ranked.sort(key=lambda r: (-r.score, r.path))
    return ranked
