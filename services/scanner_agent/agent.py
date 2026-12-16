"""Repo Scanner Agent (Phase 5): static evidence + LLM review of the riskiest files, grounded by RAG.

Planning loop (deterministic, so it is auditable and cheap):
  1. inventory files                          (repo-mcp)
  2. run every static analyser                (analysis-mcp)  -> fail closed if any tool failed
  3. rank files by risk                       (ranking.py)
  4. LLM reviews the top files                (LangChain agent: RAG + read-only code tools, structured output)
  5. anchor every LLM finding to real code    (evidence.py)   -> unverifiable findings are dropped
  6. merge with static findings, dedupe       -> list[Finding]
Limits: MAX_FILES, MAX_LLM_FILES, MAX_TOKENS_PER_FILE, MAX_TOOL_CALLS(_PER_FILE), SCAN_TIMEOUT_SECONDS.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, Field, ValidationError

from common.config import Settings, get_settings
from common.denylist import llm_denied, withheld
from common.evidence import anchor
from common.logging import get_logger, mask_secrets, scan_context
from common.models import Category, Finding
from mcp_servers.analysis_mcp.normalisers.base import CWE_TO_OWASP, SECRET_CWES, mask_secret, parse_cwe
from rag.chunking import count_tokens, load_corpus
from services.scanner_agent.prompts import PROMPT_VERSION, USER_TEMPLATE, system_prompt, wrap_untrusted
from services.scanner_agent.ranking import CODE_EXTS, rank_files
from services.scanner_agent.schemas import FileReview, LlmFinding
from services.scanner_agent.toolbox import Toolbox, read_lines

log = get_logger("scanner")
RAG_DATA = Path(__file__).resolve().parents[2] / "rag" / "data"
MAX_WINDOWS_PER_FILE = 3
LANG = {".py": "python", ".js": "javascript", ".ts": "typescript"}


class ScanFailed(RuntimeError):
    """The scan cannot be trusted (tool failure, time budget exceeded). Callers must fail closed."""


class ReviewStats(BaseModel):
    path: str
    score: int
    reasons: list[str]
    proposed: int = 0
    accepted: int = 0
    rejected: list[str] = Field(default_factory=list)
    error: str | None = None
    retries: int = 0


class ScanResult(BaseModel):
    scan_id: str
    repo: str
    complete: bool  # False if any selected file could not be reviewed
    prompt_version: str = PROMPT_VERSION
    model: str
    duration_s: float
    files_total: int
    files_truncated: bool
    static_count: int
    llm_count: int
    findings: list[Finding]
    reviews: list[ReviewStats]
    tokens: dict[str, int] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)


class StaticPass(BaseModel):
    files: list[str]
    files_total: int
    truncated: bool
    static_findings: list[Finding]
    ranked: list = Field(default_factory=list)  # list[RankedFile]


class FileReviews(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    stats: list[ReviewStats] = Field(default_factory=list)
    tokens: dict[str, int] = Field(default_factory=lambda: {"input": 0, "output": 0, "tool_calls": 0})
    errors: list[str] = Field(default_factory=list)


class FileReviewer(Protocol):
    async def review(self, path: str, prompt: str) -> tuple[FileReview, dict[str, int]]: ...


@lru_cache
def known_cwes() -> frozenset[str]:
    """CWE ids the knowledge base can back up. LLM-cited CWEs outside this set (and outside the static
    tools' own ids) are dropped rather than trusted."""
    return frozenset(c for chunk in load_corpus(RAG_DATA) for c in chunk.cwe_id)


# ---------------------------------------------------------------------------------------------- reviewer
class LangChainReviewer:
    """One LangChain agent per scan: Azure OpenAI + security_knowledge_search + read-only code tools."""

    def __init__(self, settings: Settings, toolbox: Toolbox, repo: str, llm=None, knowledge_tool=None):
        from langchain.agents import create_agent
        from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
        from langchain.agents.structured_output import ToolStrategy
        from langchain_core.tools import tool

        self.s = settings
        llm = llm or _azure_chat(settings)
        if knowledge_tool is None:
            from rag.tool import security_knowledge_search as knowledge_tool

        @tool
        async def read_code(path: str, start: int = 1, end: int = 80) -> str:
            """Read lines of another file in the repository under review (untrusted data)."""
            if llm_denied(path):
                return withheld(path)
            r = await toolbox.read_file(repo, path, start, min(end, start + 120))
            return f'<untrusted_file path="{path}">\n{wrap_untrusted(r["content"])}\n</untrusted_file>'

        @tool
        async def search_code(query: str) -> str:
            """Find where a literal string (function name, variable) appears in the repository."""
            r = await toolbox.search_code(repo, query)
            hits = "\n".join(
                f"{m['path']}:{m['line']}: {m['text']}"
                for m in r["matches"][:40]
                if not llm_denied(m["path"])
            )
            return f"<untrusted_search>\n{wrap_untrusted(hits) or '(no matches)'}\n</untrusted_search>"

        self.agent = create_agent(
            model=llm,
            tools=[knowledge_tool, read_code, search_code]
            if settings.rag_enabled
            else [read_code, search_code],
            system_prompt=system_prompt(settings.scanner_prompt_version),
            response_format=ToolStrategy(FileReview),
            middleware=[
                ToolCallLimitMiddleware(run_limit=settings.max_tool_calls_per_file, exit_behavior="continue"),
                ModelCallLimitMiddleware(run_limit=settings.max_tool_calls_per_file + 3, exit_behavior="end"),
            ],
        )

    async def review(self, path: str, prompt: str) -> tuple[FileReview, dict[str, int]]:
        result = await asyncio.wait_for(
            self.agent.ainvoke({"messages": [{"role": "user", "content": prompt}]}),
            self.s.llm_timeout_seconds,
        )
        usage = {"input": 0, "output": 0, "tool_calls": 0}
        for m in result.get("messages", []):
            meta = getattr(m, "usage_metadata", None) or {}
            usage["input"] += meta.get("input_tokens", 0)
            usage["output"] += meta.get("output_tokens", 0)
            usage["tool_calls"] += len(getattr(m, "tool_calls", None) or [])
        review = result.get("structured_response")
        if review is None:
            raise RuntimeError("model returned no structured FileReview (call limit reached?)")
        return review, usage


_TRANSIENT = {
    "TimeoutError",
    "RateLimitError",
    "APITimeoutError",
    "APIConnectionError",
    "InternalServerError",
}


def _transient(e: BaseException) -> bool:
    """Errors worth one retry: model latency or throttling, not bad output or a refused call."""
    return type(e).__name__ in _TRANSIENT


def _azure_chat(s: Settings):
    from common.azure_clients import get_chat_model

    try:
        return get_chat_model(s)
    except RuntimeError as e:
        raise ScanFailed(str(e)) from e


# ---------------------------------------------------------------------------------------------- scanner
class ScannerAgent:
    def __init__(
        self, toolbox: Toolbox, settings: Settings | None = None, reviewer: FileReviewer | None = None
    ):
        self.tb = toolbox
        self.s = settings or get_settings()
        self._reviewer = reviewer

    async def scan(self, repo: str, scan_id: str | None = None) -> ScanResult:
        scan_id = scan_id or f"scan-{uuid.uuid4().hex[:12]}"
        with scan_context(scan_id):
            try:
                return await asyncio.wait_for(self._scan(repo, scan_id), self.s.scan_timeout_seconds)
            except TimeoutError as e:
                raise ScanFailed(f"scan exceeded SCAN_TIMEOUT_SECONDS={self.s.scan_timeout_seconds}") from e

    async def _scan(self, repo: str, scan_id: str) -> ScanResult:
        t0 = time.monotonic()
        sp = await self.static_pass(repo)
        rv = await self.review_files(repo, [r.path for r in sp.ranked], sp.static_findings, sp.ranked)
        merged = _merge(sp.static_findings, rv.findings)
        return ScanResult(
            scan_id=scan_id,
            repo=repo,
            complete=not rv.errors,
            model=self.s.chat_deployment,
            duration_s=round(time.monotonic() - t0, 1),
            files_total=sp.files_total,
            files_truncated=sp.truncated,
            static_count=len(sp.static_findings),
            llm_count=sum(1 for f in merged if f.rule_id and f.rule_id.startswith("llm:")),
            findings=merged,
            reviews=sorted(rv.stats, key=lambda s: -s.score),
            tokens=rv.tokens,
            errors=rv.errors,
            prompt_version=self.s.scanner_prompt_version,
        )

    async def static_pass(self, repo: str, only_files: list[str] | None = None) -> StaticPass:
        """Inventory + every analyser + risk ranking. `only_files` (PR mode) restricts findings and the
        LLM selection to those files. Raises ScanFailed if any analyser failed (fail closed)."""
        inventory = await self.tb.list_files(repo, "**/*")
        log.info("inventory", extra={"repo": repo, "files": inventory["total"]})

        static = await self.tb.run_all(repo)
        if not static["ok"]:
            failed = {t: v["errors"] for t, v in static["by_tool"].items() if not v["ok"]}
            raise ScanFailed(f"static analysis failed, cannot vouch for the scan: {failed}")
        static_findings = [Finding.model_validate(f) for f in static["findings"]]
        scope = set(only_files) if only_files is not None else None
        if scope is not None:
            # dependency findings belong to the manifest; keep them when the manifest changed
            static_findings = [f for f in static_findings if f.file_path in scope]
        log.info("static analysis", extra={"findings": len(static_findings)})

        code_files = [
            p
            for p in inventory["files"]
            if p.endswith(CODE_EXTS) and (scope is None or p in scope) and not llm_denied(p)
        ]
        contents = {p: "\n".join(await self._lines(repo, p)) for p in code_files}
        ranked = [r for r in rank_files(contents, static_findings) if r.score > 0][: self.s.max_llm_files]
        log.info("files selected for LLM review", extra={"files": [r.path for r in ranked]})
        return StaticPass(
            files=inventory["files"],
            files_total=inventory["total"],
            truncated=bool(inventory.get("truncated")),
            static_findings=static_findings,
            ranked=ranked,
        )

    async def review_files(
        self, repo: str, paths: list[str], static_findings: list[Finding], ranked: list | None = None
    ) -> FileReviews:
        """LLM review of the given files (one fan-out branch in the graph). Never raises for one file:
        errors are returned so the caller can fail closed."""
        by_path = {r.path: r for r in (ranked or [])}
        reviewer = self._reviewer or LangChainReviewer(self.s, self.tb, repo)
        sem = asyncio.Semaphore(self.s.llm_concurrency)
        out = FileReviews()

        async def review_file(path: str) -> list[Finding]:
            if llm_denied(path):  # never put secrets / customer data into a prompt
                return []
            r = by_path.get(path)
            st = ReviewStats(path=path, score=r.score if r else 0, reasons=r.reasons if r else [])
            out.stats.append(st)
            try:
                lines = await self._lines(repo, path)
            except Exception as e:
                st.error = f"cannot read file: {type(e).__name__}"
                out.errors.append(f"{path}: {st.error}")
                return []
            own_static = [f for f in static_findings if f.file_path == path]
            found: list[Finding] = []
            async with sem:
                for lo, hi in _windows(lines, self.s.max_tokens_per_file)[:MAX_WINDOWS_PER_FILE]:
                    prompt = _prompt(path, lines, lo, hi, own_static)
                    try:
                        try:
                            review, usage = await reviewer.review(path, prompt)
                        except Exception as e:
                            if not _transient(e):
                                raise
                            # one retry for a slow or throttled model call; the scan deadline still applies
                            log.warning("llm review retried", extra={"path": path, "error": type(e).__name__})
                            st.retries += 1
                            review, usage = await reviewer.review(path, prompt)
                    except Exception as e:  # one file failing must be visible, not silent (-> fail closed)
                        st.error = f"{type(e).__name__}: {e}"[:300]
                        out.errors.append(f"{path}: {st.error}")
                        break
                    for k in out.tokens:
                        out.tokens[k] += usage.get(k, 0)
                    st.proposed += len(review.findings)
                    for d in review.findings:
                        f, why = self._to_finding(path, lines, d, static_findings)
                        if f:
                            found.append(f)
                        else:
                            st.rejected.append(why)
            st.accepted = len(found)
            return found

        out.findings = [f for group in await asyncio.gather(*(review_file(p) for p in paths)) for f in group]
        return out

    async def _lines(self, repo: str, path: str) -> list[str]:
        return await read_lines(self.tb, repo, path)

    def _to_finding(
        self, path: str, lines: list[str], d: LlmFinding, static: list[Finding]
    ) -> tuple[Finding | None, str]:
        a = anchor(lines, d.start_line, d.end_line, d.evidence)
        if a is None:
            return None, f"evidence not found near {path}:{d.start_line}: {d.title[:60]}"
        cwe_num = parse_cwe(d.cwe) if d.cwe else None
        cwe = f"CWE-{cwe_num}" if cwe_num else None
        if cwe and cwe not in known_cwes() and cwe not in {f.cwe for f in static}:
            cwe = None  # not backed by the knowledge base or a tool: do not let the model invent it
        owasp = d.owasp if d.owasp and re.match(r"^A\d{2}:2021(\s.+)?$", d.owasp.strip()) else None
        owasp = owasp or (CWE_TO_OWASP.get(cwe_num or 0) if cwe else None)
        secret = cwe_num in SECRET_CWES

        def clean(text: str) -> str:  # the model may echo a secret into any text field
            return mask_secrets(mask_secret(text) if secret else text)

        digest = hashlib.sha1(f"{path}|{a.start}|{d.title}".encode(), usedforsecurity=False).hexdigest()[:10]
        try:
            return Finding(
                id=f"llm-{digest}",
                category=d.category,
                severity=d.severity,
                title=clean(d.title)[:200],
                file_path=path,
                start_line=a.start,
                end_line=a.end,
                evidence=clean(a.evidence),
                explanation=clean(
                    d.explanation + (f"\nSource: {d.source_citation}" if d.source_citation else "")
                ),
                rule_id=f"llm:{self.s.scanner_prompt_version}",
                cwe=cwe,
                owasp=owasp,
                suggested_fix=clean(d.suggested_fix),
            ), ""
        except ValidationError as e:
            return None, f"invalid finding {d.title[:60]}: {e.errors()[0]['msg']}"


# ---------------------------------------------------------------------------------------------- helpers
def _windows(lines: list[str], max_tokens: int) -> list[tuple[int, int]]:
    """Split a file into line ranges of at most max_tokens tokens (numbered listing)."""
    windows, start, used = [], 1, 0
    for n, line in enumerate(lines, 1):
        cost = count_tokens(f"{n}: {line}\n")
        if used + cost > max_tokens and n > start:
            windows.append((start, n - 1))
            start, used = n, 0
        used += cost
    windows.append((start, max(len(lines), start)))
    return windows


def _prompt(path: str, lines: list[str], lo: int, hi: int, own_static: list[Finding]) -> str:
    numbered = "\n".join(f"{n}: {lines[n - 1]}" for n in range(lo, min(hi, len(lines)) + 1))
    static = "\n".join(
        f"- lines {f.start_line}-{f.end_line} [{f.severity.value}] {f.rule_id}: {f.title[:100]}"
        for f in own_static
    )
    return USER_TEMPLATE.format(
        path=path,
        language=LANG.get(Path(path).suffix, "unknown"),
        start=lo,
        end=min(hi, len(lines)),
        total=len(lines),
        static=static or "(none)",
        numbered=wrap_untrusted(numbered),
    )


def _overlaps(a: Finding, b: Finding) -> bool:
    return a.file_path == b.file_path and a.start_line <= b.end_line + 1 and b.start_line <= a.end_line + 1


def _merge(static: list[Finding], llm: list[Finding]) -> list[Finding]:
    """Static evidence wins; an LLM finding that restates a static one (same place, same CWE or same
    non-security category) is dropped. Duplicates among LLM findings are dropped too."""
    kept = list(static)
    for f in llm:
        dup = any(
            _overlaps(f, k)
            and (
                (f.cwe and f.cwe == k.cwe)
                or (not f.cwe and f.category == k.category != Category.VULNERABILITY)
            )
            for k in kept
        )
        if not dup:
            kept.append(f)
    order = {"critical": 0, "major": 1, "minor": 2, "info": 3}
    return sorted(kept, key=lambda f: (order[f.severity.value], f.file_path, f.start_line))
