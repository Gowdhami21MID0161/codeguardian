"""Phase 4 checkpoint: retrieval quality on 10 test questions (target: >= 9/10 return the right source).

    .\\.venv\\Scripts\\python.exe -m evaluation.rag_eval                 # hybrid, k from RAG_TOP_K
    .\\.venv\\Scripts\\python.exe -m evaluation.rag_eval --k 3 6 --compare-keyword   # experiment grid

A question passes when one of the top-k passages carries the expected CWE id, or its title contains the
expected keyword. Results are written to evaluation/results/ for the evaluation sheet.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from rag.retrieve import Passage

HERE = Path(__file__).parent
QUESTIONS = HERE / "rag_questions.csv"
RESULTS = HERE / "results"
PASS_MARK = 9

RetrieveFn = Callable[[str, str | None, int], list[Passage]]


@dataclass
class Outcome:
    qid: str
    question: str
    hit: bool
    rank: int | None
    top_source: str


def load_questions(path: Path = QUESTIONS) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def is_hit(p: Passage, expected_cwe: str, expected_title: str) -> bool:
    return (expected_cwe and expected_cwe in p.cwe_id) or (
        bool(expected_title) and expected_title.lower() in p.title.lower()
    )


def evaluate(questions: list[dict], retrieve_fn: RetrieveFn, k: int) -> list[Outcome]:
    out = []
    for q in questions:
        passages = retrieve_fn(q["question"], q.get("language") or None, k)
        rank = next(
            (i for i, p in enumerate(passages, 1) if is_hit(p, q["expected_cwe"], q["expected_title"])), None
        )
        top = passages[0].citation if passages else "(no results)"
        out.append(Outcome(q["id"], q["question"], rank is not None, rank, top))
    return out


def mrr(outcomes: list[Outcome]) -> float:
    return sum(1 / o.rank for o in outcomes if o.rank) / len(outcomes)


def main() -> int:
    from rag.retrieve import retrieve

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--k", type=int, nargs="+", default=[5])
    ap.add_argument("--compare-keyword", action="store_true", help="also run keyword-only (no vectors)")
    args = ap.parse_args()

    questions = load_questions()
    RESULTS.mkdir(exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    modes = [("hybrid", True)] + ([("keyword", False)] if args.compare_keyword else [])
    summary_rows = []
    primary_hits = 0

    for mode, use_vector in modes:
        for k in args.k:

            def fn(q, lang, kk, _v=use_vector):
                return retrieve(q, language=lang, k=kk, use_vector=_v)

            outcomes = evaluate(questions, fn, k)
            hits = sum(o.hit for o in outcomes)
            if (mode, k) == ("hybrid", args.k[0]):
                primary_hits = hits
            print(f"\n=== {mode}, k={k}: {hits}/{len(outcomes)} hit, MRR {mrr(outcomes):.2f} ===")
            for o in outcomes:
                status = "PASS" if o.hit else "MISS"
                print(
                    f"  {o.qid} {status} rank={o.rank or '-':<2} {o.question[:60]:60} | {o.top_source[:70]}"
                )
            with (RESULTS / f"rag_eval_{stamp}_{mode}_k{k}.csv").open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["id", "question", "hit", "rank", "top_source"])
                w.writerows([[o.qid, o.question, o.hit, o.rank or "", o.top_source] for o in outcomes])
            summary_rows.append([mode, k, hits, len(outcomes), f"{mrr(outcomes):.2f}"])

    with (RESULTS / f"rag_eval_{stamp}_summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["mode", "k", "hits", "total", "mrr"])
        w.writerows(summary_rows)

    ok = primary_hits >= PASS_MARK
    verdict = "PASSED" if ok else "FAILED"
    print(f"\nPhase 4 checkpoint {verdict}: {primary_hits}/{len(questions)} (need {PASS_MARK})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
