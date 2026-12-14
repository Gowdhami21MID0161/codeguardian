"""Anchor LLM findings to real code (spec 4.1 design principle: never let the LLM invent a location).

The model proposes a line range and a quoted snippet. We look for that snippet in the actual file
near the claimed lines; if found, the finding is re-anchored to the real lines and its evidence is
replaced by the exact file text. If not found, the finding is rejected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SEARCH_RADIUS = 10  # lines around the claimed location the snippet may be found in
MAX_SPAN = 30


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _matches(want: str, line: str) -> bool:
    """Snippet line equals, or is contained in, the real line (models often trim long lines).
    A real line contained in the snippet only counts if it is substantial (not just ')' or 'else:')."""
    if not line:
        return False
    return want == line or want in line or (len(line) >= 12 and line in want)


@dataclass
class Anchor:
    start: int
    end: int
    evidence: str


def anchor(lines: list[str], start: int, end: int, snippet: str) -> Anchor | None:
    """Return the real location of `snippet` near [start, end], or None if it is not in the file."""
    wanted = [_norm(ln) for ln in snippet.splitlines() if _norm(ln)]
    # Models sometimes echo the "N: " line-number prefix they were shown; strip it.
    wanted = [re.sub(r"^\d+:\s?", "", w) for w in wanted]
    wanted = [w for w in wanted if w]
    if not wanted or not lines:
        return None
    norm_lines = [_norm(ln) for ln in lines]
    lo = max(1, min(start, end) - SEARCH_RADIUS)
    hi = min(len(lines), max(start, end) + SEARCH_RADIUS)

    first = wanted[0]
    # candidate starts nearest to the claimed start first
    candidates = sorted(range(lo, hi + 1), key=lambda n: abs(n - start))
    for n in candidates:
        if not _matches(first, norm_lines[n - 1]):
            continue
        # match the remaining snippet lines in order, allowing blank lines in between
        i, cur = 1, n
        while i < len(wanted) and cur < len(lines) and cur - n < MAX_SPAN:
            cur += 1
            if not norm_lines[cur - 1]:
                continue
            if _matches(wanted[i], norm_lines[cur - 1]):
                i += 1
            else:
                break
        if i == len(wanted):
            evidence = "\n".join(lines[n - 1 : cur]).strip("\n")
            return Anchor(n, cur, evidence)
    return None


def evidence_at(lines: list[str], start: int, end: int, evidence: str) -> bool:
    """True if `evidence` is the code at [start, end] (whitespace-insensitive).

    Secret findings carry masked evidence ("AKI****"), so the file text is masked the same way before
    comparing. Used by the code validator and the report validator to reject invented locations.
    """
    from common.logging import mask_secrets
    from mcp_servers.analysis_mcp.normalisers.base import mask_secret

    if start < 1 or end < start or end > len(lines) or not evidence.strip():
        return False
    window = "\n".join(lines[start - 1 : end])
    want = _norm(evidence)
    candidates = {window, mask_secret(window), mask_secrets(window), mask_secrets(mask_secret(window))}
    for c in map(_norm, candidates):
        # the snippet must be (most of) the reported lines, not a stray token that happens to be there
        if want == c or (want in c and len(want) >= 0.6 * len(c)):
            return True
    return False
