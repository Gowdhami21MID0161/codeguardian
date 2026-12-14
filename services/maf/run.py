"""Run the MAF workflows on a local folder (dev) and print decision, hops and timing.

python -m services.maf.run --local evaluation/seeded_repo [--variant concurrent] [--llm]
"""

from __future__ import annotations

import argparse
import asyncio
import time
import uuid

from common.config import get_settings
from services.agents import LocalAgents
from services.maf.workflows import Job, WorkflowDeps, run_workflow
from services.runtime import AgentRuntime
from services.scanner_agent.toolbox import LocalToolbox


async def main_async(a) -> int:
    s = get_settings()
    tb = LocalToolbox(s)
    ws = f"maf-{uuid.uuid4().hex[:8]}"
    tb.repo.clone_repo(a.local, "main", ws)
    agents = LocalAgents(AgentRuntime(settings=s, toolbox=tb, use_llm=a.llm))
    try:
        for variant in ["sequential", "concurrent"] if a.variant == "both" else [a.variant]:
            t0 = time.perf_counter()
            job = Job(f"scan-{variant}", "local", ws)
            out, hops = await run_workflow(WorkflowDeps(s, agents, use_llm=a.llm), job, variant)
            dt = time.perf_counter() - t0
            d = out.decision
            n = len((out.report or {}).get("findings") or [])
            print(
                f"\n[{variant}] decision={d['decision']} fail_closed={d['fail_closed']} counts={d['counts']}"
            )
            print(f"   findings={n} report_attempts={out.report_attempts} time={dt:.1f}s")
            for h in hops:
                print(f"   {h['agent']}.{h['skill']:<18} {h['ms']:>6} ms ok={h['ok']}")
            for e in out.errors:
                print(f"   error: {e}")
    finally:
        tb.repo.remove_repo(ws)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--local", required=True, help="folder to scan (copied into the workspace, never executed)"
    )
    ap.add_argument("--variant", choices=["sequential", "concurrent", "both"], default="both")
    ap.add_argument("--llm", action="store_true", help="LLM review/validation (needs az login + AOAI)")
    return asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
