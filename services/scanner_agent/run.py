"""Run the scanner on a repository and save the raw output.

# seeded repo, tools in-process (needs az login + AOAI_ENDPOINT + SEARCH_ENDPOINT):
.\\.venv\\Scripts\\python.exe -m services.scanner_agent.run --local evaluation/seeded_repo --evaluate
# same, through the running MCP servers (mcp_servers/run_local.ps1):
.\\.venv\\Scripts\\python.exe -m services.scanner_agent.run --local evaluation/seeded_repo --mcp --evaluate
# a GitHub repo you own:
.\\.venv\\Scripts\\python.exe -m services.scanner_agent.run --url https://github.com/<you>/<repo> --ref main
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter

from common.config import ROOT, get_settings
from services.scanner_agent.agent import ScanFailed, ScannerAgent, ScanResult
from services.scanner_agent.toolbox import open_toolbox

RESULTS = ROOT / "evaluation" / "results"


async def run(args) -> ScanResult:
    s = get_settings()
    if args.local:
        s = s.model_copy(update={"repo_allow_local": True})  # dev only: copy a folder under evaluation/
    async with open_toolbox(s, use_mcp=args.mcp) as tb:
        source = str((ROOT / args.local).resolve()) if args.local else args.url
        cloned = await tb.clone_repo(source, args.ref, args.name)
        print(f"cloned {cloned['repo']} ({cloned['files']} files)")
        return await ScannerAgent(tb, s).scan(cloned["repo"])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--local", help="folder under evaluation/ (dev only)")
    src.add_argument("--url", help="https git URL")
    ap.add_argument("--ref", default="main")
    ap.add_argument("--name", default="seeded")
    ap.add_argument("--mcp", action="store_true", help="use the MCP servers instead of in-process tools")
    ap.add_argument("--evaluate", action="store_true", help="score against evaluation/ground_truth.csv")
    args = ap.parse_args()

    try:
        result = asyncio.run(run(args))
    except ScanFailed as e:
        print(f"SCAN FAILED (fail closed): {e}", file=sys.stderr)
        return 2

    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"{result.scan_id}.json"
    out.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    by_sev = Counter(f.severity.value for f in result.findings)
    counts = f"static {result.static_count}, LLM {result.llm_count}"
    print(f"\nscan {result.scan_id}: {len(result.findings)} findings ({counts}) in {result.duration_s}s")
    print(f"complete={result.complete}")
    print("by severity:", dict(by_sev))
    print("tokens:", result.tokens)
    for r in result.reviews:
        print(f"  reviewed {r.path:35} score={r.score:3} proposed={r.proposed} accepted={r.accepted} "
              f"rejected={len(r.rejected)}" + (f" ERROR {r.error}" if r.error else ""))  # fmt: skip
        for why in r.rejected:
            print(f"      rejected: {why}")
    for e in result.errors:
        print("  error:", e)
    print(f"raw output: {out.relative_to(ROOT)}")

    if args.evaluate:
        from evaluation.evaluate import print_report, score

        report = score(json.loads(out.read_text(encoding="utf-8"))["findings"])
        print_report(report)
    return 0 if result.complete else 1


if __name__ == "__main__":
    sys.exit(main())
