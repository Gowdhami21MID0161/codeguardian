"""Phase 6 checkpoint runner: scan -> validate findings -> build report -> validate report (with retries).

    # full run on the seeded repo (needs az login, AOAI + AI Search):
    .\\.venv\\Scripts\\python.exe -m services.validator_agent.run --local evaluation/seeded_repo
    # reuse a Phase 5 scan instead of scanning again:
    ...run --local evaluation/seeded_repo --scan evaluation/results/<scan>.json
    # corrupt the first report draft (fake path + wrong count) and watch the validator catch it:
    ...run --local evaluation/seeded_repo --scan evaluation/results/<scan>.json --corrupt
    # offline (no LLM anywhere; static findings + evidence checks only):
    ...run --local evaluation/seeded_repo --no-llm --corrupt

Writes evaluation/results/<scan_id>.validation.json, .report.json, .report.md and prints the false-positive
count before and after validation against the ground truth.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from common.config import ROOT, get_settings
from evaluation.evaluate import score
from services.report_agent.report import ReportGenerator, render_markdown
from services.report_validator_agent.debug import corrupt  # noqa: F401 (re-export for callers)
from services.report_validator_agent.loop import build_validated_report
from services.report_validator_agent.validator import ReportValidator
from services.scanner_agent.agent import ScanFailed, ScannerAgent
from services.scanner_agent.schemas import FileReview
from services.scanner_agent.toolbox import open_toolbox, read_lines
from services.validator_agent.validator import CodeValidator

RESULTS = ROOT / "evaluation" / "results"


class _NoLlm:
    async def review(self, path, prompt):
        return FileReview(findings=[]), {}


async def run(args) -> int:
    s = get_settings().model_copy(update={"repo_allow_local": True})
    use_llm = not args.no_llm
    async with open_toolbox(s, use_mcp=args.mcp) as tb:
        cloned = await tb.clone_repo(str((ROOT / args.local).resolve()), "main", args.name)
        repo = cloned["repo"]
        if args.scan:
            data = json.loads((ROOT / args.scan).read_text(encoding="utf-8"))
            scan_id, findings = data["scan_id"], data["findings"]
            from common.models import Finding

            findings = [Finding.model_validate(f) for f in findings]
        else:
            try:
                scan = await ScannerAgent(tb, s, None if use_llm else _NoLlm()).scan(repo)
            except ScanFailed as e:
                print(f"SCAN FAILED (fail closed): {e}", file=sys.stderr)
                return 2
            scan_id, findings = scan.scan_id, scan.findings

        validation = await CodeValidator(tb, s, use_llm=use_llm).validate(repo, findings)

        cache: dict[str, list[str] | None] = {}

        async def lines_of(path: str) -> list[str] | None:
            if path not in cache:
                try:
                    cache[path] = await read_lines(tb, repo, path)
                except Exception:
                    cache[path] = None
            return cache[path]

        outcome = await build_validated_report(
            scan_id,
            validation,
            ReportGenerator(use_llm=use_llm),
            ReportValidator(s, use_llm=use_llm),
            lines_of,
            corrupt=corrupt if args.corrupt else None,
        )

    RESULTS.mkdir(parents=True, exist_ok=True)
    base = RESULTS / scan_id
    base.with_suffix(".validation.json").write_text(validation.model_dump_json(indent=2), encoding="utf-8")
    base.with_suffix(".report.json").write_text(outcome.report.model_dump_json(indent=2), encoding="utf-8")
    base.with_suffix(".report.md").write_text(render_markdown(outcome.report), encoding="utf-8")

    before = score([f.model_dump(mode="json") for f in findings])
    after = score([f.model_dump(mode="json") for f in outcome.report.findings])
    print(
        f"\nvalidation: kept {len(validation.findings)}, rejected {len(validation.rejected)}, "
        f"suppressed {len(validation.suppressed)}, disputed {len(validation.disputed)}, "
        f"complete={validation.complete}"
    )
    for r in validation.rejected:
        print(
            f"  rejected [{r.stage}] {r.finding.file_path}:{r.finding.start_line} "
            f"{r.finding.title[:50]} - {r.reason[:90]}"
        )
    for i, v in enumerate(outcome.verdicts, 1):
        kinds = ", ".join(f"{d.kind}({d.finding_id or '-'})" for d in v.blocking) or "none"
        print(f"report attempt {i}: approved={v.approved}  blocking defects: {kinds}")
    print(f"\nfalse positives  before: {len(before.false_positives)}  after: {len(after.false_positives)}")
    print(f"precision        before: {before.precision:.1%}  after: {after.precision:.1%}")
    print(f"recall           before: {before.recall:.1%}  after: {after.recall:.1%}")
    print(f"report: {outcome.status.upper()}  -> {base.with_suffix('.report.md').relative_to(ROOT)}")
    return 0 if outcome.approved else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local", required=True, help="folder under evaluation/ (dev only)")
    ap.add_argument("--name", default="seeded")
    ap.add_argument("--scan", help="reuse a saved scan JSON from services.scanner_agent.run")
    ap.add_argument("--mcp", action="store_true")
    ap.add_argument("--corrupt", action="store_true", help="corrupt the first report draft")
    ap.add_argument(
        "--no-llm", action="store_true", help="offline: static findings and mechanical checks only"
    )
    return asyncio.run(run(ap.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
