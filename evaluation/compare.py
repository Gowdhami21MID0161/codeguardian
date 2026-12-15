"""Phase 13: compare prompt versions and retrieval settings on the seeded repo (spec 8.2 / 9).

    .\\.venv\\Scripts\\python.exe -m evaluation.compare [--repeats 2] [--only baseline,rag-off]

Each variant runs the scanner (live LLM + analysers) in its own process with different settings, then is
scored against ground_truth.csv. Results: evaluation/results/comparison.csv and comparison.md.
gpt-4.1-mini is not fully deterministic even at temperature 0: use --repeats to see the spread.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

from evaluation.evaluate import score

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "evaluation" / "results"

VARIANTS: dict[str, dict[str, str]] = {
    "baseline": {"SCANNER_PROMPT_VERSION": "scanner-v2", "RAG_ENABLED": "true", "RAG_TOP_K": "5"},
    "prompt-noguide": {
        "SCANNER_PROMPT_VERSION": "scanner-v2-noguide",
        "RAG_ENABLED": "true",
        "RAG_TOP_K": "5",
    },
    "rag-off": {"SCANNER_PROMPT_VERSION": "scanner-v2", "RAG_ENABLED": "false", "RAG_TOP_K": "5"},
    "rag-k3": {"SCANNER_PROMPT_VERSION": "scanner-v2", "RAG_ENABLED": "true", "RAG_TOP_K": "3"},
    "rag-k6": {"SCANNER_PROMPT_VERSION": "scanner-v2", "RAG_ENABLED": "true", "RAG_TOP_K": "6"},
}
FIELDS = ["variant", "run", "recall", "vuln_recall", "precision", "f1", "findings", "false_positives",
          "tokens_in", "tokens_out", "seconds", "raw"]  # fmt: skip


def run_variant(name: str, env: dict[str, str], i: int) -> dict:
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, "-m", "services.scanner_agent.run", "--local", "evaluation/seeded_repo"],
        cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True, timeout=1800,
    )  # fmt: skip
    m = re.search(r"raw output: (\S+)", p.stdout)
    if not m:
        return {"variant": name, "run": i, "raw": f"FAILED: {(p.stderr or p.stdout)[-300:]}"}
    raw = ROOT / m.group(1)
    import json

    data = json.loads(raw.read_text(encoding="utf-8"))
    rep = score(data["findings"])
    tok = data.get("tokens") or {}
    return {
        "variant": name, "run": i, "recall": round(rep.recall, 3), "vuln_recall": round(rep.vuln_recall, 3),
        "precision": round(rep.precision, 3), "f1": round(rep.f1, 3), "findings": rep.total_findings,
        "false_positives": len(rep.false_positives), "tokens_in": tok.get("input", 0),
        "tokens_out": tok.get("output", 0), "seconds": round(time.time() - t0), "raw": str(raw.relative_to(ROOT)),
    }  # fmt: skip


def summary(rows: list[dict]) -> str:
    lines = [
        "| Variant | Runs | Recall | Vuln recall | Precision | F1 | Tokens in/out (avg) |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in dict.fromkeys(r["variant"] for r in rows):
        ok = [r for r in rows if r["variant"] == name and "recall" in r]
        if not ok:
            lines.append(f"| {name} | 0 | failed | | | | |")
            continue

        def rng(k: str, ok: list[dict] = ok) -> str:
            v = [r[k] for r in ok]
            mean = statistics.mean(v)
            return f"{mean:.1%}" + (f" ({min(v):.0%}–{max(v):.0%})" if len(v) > 1 else "")

        tin = round(statistics.mean(r["tokens_in"] for r in ok))
        tout = round(statistics.mean(r["tokens_out"] for r in ok))
        lines.append(f"| {name} | {len(ok)} | {rng('recall')} | {rng('vuln_recall')} | {rng('precision')} | "
                     f"{rng('f1')} | {tin:,} / {tout:,} |")  # fmt: skip
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--only", help="comma list of variants")
    a = ap.parse_args()
    names = a.only.split(",") if a.only else list(VARIANTS)
    rows = []
    for name in names:
        for i in range(1, a.repeats + 1):
            r = run_variant(name, VARIANTS[name], i)
            rows.append(r)
            print(
                f"{name} #{i}: "
                + ", ".join(f"{k}={r[k]}" for k in FIELDS[2:8] if k in r)
                + ("" if "recall" in r else r["raw"])
            )
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "comparison.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(rows)
    md = summary(rows)
    (RESULTS / "comparison.md").write_text(md + "\n", encoding="utf-8")
    print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
