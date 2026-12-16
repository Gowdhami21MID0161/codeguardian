"""Deterministic helpers shared by every normaliser (no LLM involved).

- Severity comes from a fixed table (tool level, escalated by CWE) — spec section 4.3.
- Evidence is always re-read from the actual file at the reported lines, so it is real code.
- Secrets in evidence are masked (rule 6).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from common.logging import mask_secrets
from common.models import Category, Finding, Severity
from common.sandbox import safe_path

MAX_EVIDENCE_LINES = 15

# Spec 4.3: injection, RCE, insecure deserialisation, hard-coded credentials -> critical
CRITICAL_CWES = {77, 78, 89, 94, 95, 502, 798}
# Weak crypto, weak randomness, hard-coded passwords, path traversal, XXE, SSRF, outdated deps -> major
MAJOR_CWES = {20, 22, 259, 295, 326, 327, 328, 330, 338, 611, 916, 918, 1104, 1395}
SECRET_CWES = {259, 798}

_ORDER = [Severity.INFO, Severity.MINOR, Severity.MAJOR, Severity.CRITICAL]

CWE_TO_OWASP = {
    20: "A03:2021 Injection",
    22: "A01:2021 Broken Access Control",
    77: "A03:2021 Injection",
    78: "A03:2021 Injection",
    89: "A03:2021 Injection",
    94: "A03:2021 Injection",
    95: "A03:2021 Injection",
    259: "A07:2021 Identification and Authentication Failures",
    295: "A02:2021 Cryptographic Failures",
    326: "A02:2021 Cryptographic Failures",
    327: "A02:2021 Cryptographic Failures",
    328: "A02:2021 Cryptographic Failures",
    330: "A02:2021 Cryptographic Failures",
    338: "A02:2021 Cryptographic Failures",
    489: "A05:2021 Security Misconfiguration",
    502: "A08:2021 Software and Data Integrity Failures",
    611: "A05:2021 Security Misconfiguration",
    798: "A07:2021 Identification and Authentication Failures",
    916: "A02:2021 Cryptographic Failures",
    918: "A10:2021 Server-Side Request Forgery",
    1104: "A06:2021 Vulnerable and Outdated Components",
    1395: "A06:2021 Vulnerable and Outdated Components",
}

FIX_HINTS = {
    77: "Avoid building shell commands from input; pass an argument list to subprocess without shell=True.",
    78: "Pass an argument list to subprocess without shell=True; validate input against an allow-list.",
    89: "Use a parameterised query (placeholders plus a parameters tuple) instead of string formatting.",
    94: "Never evaluate input as code; use a safe parser (e.g. ast.literal_eval or json).",
    95: "Never evaluate input as code; use a safe parser (e.g. ast.literal_eval or json).",
    259: "Remove the password from source; load it from Key Vault or an environment variable.",
    327: "Use a modern algorithm: bcrypt/argon2/scrypt for passwords, SHA-256+ for integrity.",
    328: "Use a modern algorithm: bcrypt/argon2/scrypt for passwords, SHA-256+ for integrity.",
    330: "Use the secrets module (secrets.token_urlsafe) for security-sensitive random values.",
    338: "Use the secrets module (secrets.token_urlsafe) for security-sensitive random values.",
    502: "Do not deserialise untrusted data with pickle/unsafe YAML; use json or yaml.safe_load.",
    798: "Remove the credential from source, rotate it, and load it from Key Vault at runtime.",
    1395: "Upgrade the package to a fixed version and pin it.",
}


def severity_for(tool_level: Severity, cwe: int | None) -> Severity:
    """Tool severity, escalated (never lowered) by the CWE class."""
    floor = Severity.INFO
    if cwe in CRITICAL_CWES:
        floor = Severity.CRITICAL
    elif cwe in MAJOR_CWES:
        floor = Severity.MAJOR
    return max(tool_level, floor, key=_ORDER.index)


def cwe_str(cwe: int | None) -> str | None:
    return f"CWE-{cwe}" if cwe else None


def parse_cwe(value: object) -> int | None:
    """Accept 89, '89', 'CWE-89', 'CWE-89: Improper ...' or a list of those (first wins)."""
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, int):
        return value or None
    if isinstance(value, str) and (m := re.search(r"(\d{1,5})", value)):
        return int(m.group(1))
    return None


def read_evidence(repo_root: Path, rel_path: str, start: int, end: int) -> tuple[str, int, int] | None:
    """Exact source lines at the reported location, or None if they do not exist."""
    try:
        f = safe_path(repo_root, rel_path)
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
    if start < 1 or start > len(lines):
        return None
    end = min(max(end, start), len(lines), start + MAX_EVIDENCE_LINES - 1)
    snippet = "\n".join(lines[start - 1 : end]).strip("\n")
    return (snippet, start, end) if snippet.strip() else None


_QUOTED = re.compile(r"""(["'])([^"'\s]{4,})\1""")


def mask_secret(text: str, secret: str | None = None) -> str:
    """Mask a known secret value, or every quoted literal of 4+ chars, keeping 3 chars as a hint."""
    if secret:
        return text.replace(secret, secret[:3] + "****")
    return _QUOTED.sub(lambda m: f"{m.group(1)}{m.group(2)[:3]}****{m.group(1)}", text)


def finding_id(tool: str, rule: str, path: str, line: int) -> str:
    digest = hashlib.sha1(f"{tool}|{rule}|{path}|{line}".encode(), usedforsecurity=False).hexdigest()
    return f"{tool}-{digest[:10]}"


def make_finding(
    *,
    tool: str,
    repo_root: Path,
    rel_path: str,
    start: int,
    end: int,
    rule_id: str,
    category: Category,
    severity: Severity,
    title: str,
    explanation: str,
    cwe: int | None = None,
    owasp: str | None = None,
    fix: str | None = None,
    secret: str | None = None,
    reference: str | None = None,
) -> Finding | None:
    ev = read_evidence(repo_root, rel_path, start, end)
    if ev is None:
        return None  # no real code at that location -> never report it
    evidence, start, end = ev
    if cwe in SECRET_CWES or secret:
        # Tools echo the secret in their messages too (e.g. Bandit B105), so mask every text field.
        evidence, title, explanation = (
            mask_secret(mask_secret(t, secret)) if secret else mask_secret(t)
            for t in (evidence, title, explanation)
        )
    # Any tool's evidence can hold a credential (a Ruff/Bandit hit on a line with a token): mask every field
    # of every finding; evidence_at() compares against the file masked the same way.
    evidence, title, explanation = mask_secrets(evidence), mask_secrets(title), mask_secrets(explanation)
    hint = mask_secrets(
        fix or FIX_HINTS.get(cwe or 0) or (f"See rule documentation: {reference}" if reference else "")
    )
    return Finding(
        id=finding_id(tool, rule_id, rel_path, start),
        category=category,
        severity=severity,
        title=title[:200],
        file_path=rel_path,
        start_line=start,
        end_line=end,
        evidence=evidence,
        explanation=explanation,
        rule_id=f"{tool}:{rule_id}",
        cwe=cwe_str(cwe),
        owasp=owasp or CWE_TO_OWASP.get(cwe or 0),
        suggested_fix=hint or "Review and fix according to the rule description.",
    )
