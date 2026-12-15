"""Scanner Agent skills (A2A). Input and output are JSON dicts; findings are `common.models.Finding`."""

from __future__ import annotations

from common.models import Finding
from services.runtime import AgentInfo, AgentRuntime, Handler, SkillInfo
from services.scanner_agent.agent import ScannerAgent

AGENT = AgentInfo(
    name="scanner",
    title="CodeGuardian Scanner Agent",
    description="Runs the static analysers on a cloned workspace and reviews the riskiest files with the "
    "LLM. Every LLM finding is re-anchored to real code or dropped.",
    skills=(
        SkillInfo(
            "static_scan",
            "Static scan",
            "Inventory + Semgrep/Bandit/pip-audit/Gitleaks/Ruff on a workspace; with changed_files "
            "only those files are kept (PR diff scope). Returns static findings and files ranked by risk.",
            ("scan", "static-analysis", "scan_diff"),
        ),
        SkillInfo(
            "scan_files",
            "Review files",
            "LLM review of a group of files with RAG and read-only code tools; "
            "findings are evidence-anchored.",
            ("scan", "llm"),
        ),
    ),
)


def handlers(rt: AgentRuntime) -> dict[str, Handler]:
    async def static_scan(p: dict) -> dict:
        agent = ScannerAgent(rt.toolbox, rt.settings, rt.reviewer)
        sp = await agent.static_pass(p["workspace"], only_files=p.get("changed_files"))
        return {
            "static_findings": [f.model_dump(mode="json") for f in sp.static_findings],
            "ranked": [r.path for r in sp.ranked],
            "files_total": sp.files_total,
        }

    async def scan_files(p: dict) -> dict:
        static = [Finding.model_validate(f) for f in p.get("static_findings") or []]
        rv = await ScannerAgent(rt.toolbox, rt.settings, rt.reviewer).review_files(
            p["workspace"], list(p["files"]), static
        )
        return {
            "findings": [f.model_dump(mode="json") for f in rv.findings],
            "errors": rv.errors,
            "tokens": rv.tokens,
        }

    return {"static_scan": static_scan, "scan_files": scan_files}
