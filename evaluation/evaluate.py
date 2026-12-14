"""Precision / recall / F1 of a scan against the seeded ground truth (spec 8.2).

    .\\.venv\\Scripts\\python.exe -m evaluation.evaluate evaluation/results/<scan_id>.json

A finding matches a ground-truth defect when it is in the same file, the line ranges overlap
(±1 line) and the categories are compatible (bug and error are interchangeable).
"""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).parent
GROUND_TRUTH = HERE / "ground_truth.csv"
GROUPS = {"vulnerability": "vuln", "bug": "defect", "error": "defect", "code_smell": "smell"}
TARGETS = {"recall": 0.80, "vuln_recall": 0.90, "precision": 0.80}


@dataclass
class Report:
    total_truth: int
    total_findings: int
    found: list[str] = field(default_factory=list)
    missed: list[dict] = field(default_factory=list)
    false_positives: list[dict] = field(default_factory=list)
    by_category: dict[str, tuple[int, int]] = field(default_factory=dict)  # category -> (found, total)
    severity_agreement: float = 0.0

    @property
    def recall(self) -> float:
        return len(self.found) / self.total_truth if self.total_truth else 0.0

    @property
    def precision(self) -> float:
        tp = self.total_findings - len(self.false_positives)
        return tp / self.total_findings if self.total_findings else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def vuln_recall(self) -> float:
        f, t = self.by_category.get("vulnerability", (0, 0))
        return f / t if t else 0.0


def load_truth(path: Path = GROUND_TRUTH) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["start_line"], r["end_line"] = int(r["start_line"]), int(r["end_line"])
    return rows


def matches(f: dict, t: dict) -> bool:
    return (
        f["file_path"] == t["file"]
        and f["start_line"] <= t["end_line"] + 1
        and t["start_line"] <= f["end_line"] + 1
        and GROUPS.get(f["category"]) == GROUPS.get(t["category"])
    )


def score(findings: list[dict], truth: list[dict] | None = None) -> Report:
    truth = truth if truth is not None else load_truth()
    rep = Report(total_truth=len(truth), total_findings=len(findings))
    agree = matched_pairs = 0
    for t in truth:
        hits = [f for f in findings if matches(f, t)]
        if hits:
            rep.found.append(t["id"])
            matched_pairs += 1
            agree += any(f["severity"] == t["severity"] for f in hits)
        else:
            rep.missed.append(t)
    rep.false_positives = [f for f in findings if not any(matches(f, t) for t in truth)]
    for cat in sorted({t["category"] for t in truth}):
        ids = [t["id"] for t in truth if t["category"] == cat]
        rep.by_category[cat] = (sum(i in rep.found for i in ids), len(ids))
    rep.severity_agreement = agree / matched_pairs if matched_pairs else 0.0
    return rep


def print_report(rep: Report) -> None:
    def mark(name: str, value: float) -> str:
        return f"{value:6.1%}  " + (
            "meets target" if value >= TARGETS[name] else f"below {TARGETS[name]:.0%} target"
        )

    print("\n=== Evaluation against ground truth ===")
    print(f"findings {rep.total_findings}, seeded defects {rep.total_truth}")
    print(f"recall        {mark('recall', rep.recall)}")
    print(f"vuln recall   {mark('vuln_recall', rep.vuln_recall)}")
    print(f"precision     {mark('precision', rep.precision)}   (false positives: {len(rep.false_positives)})")
    print(f"F1            {rep.f1:6.1%}")
    print(f"severity agreement on found defects {rep.severity_agreement:.0%}")
    for cat, (f, t) in rep.by_category.items():
        print(f"  {cat:13} {f}/{t}")
    if rep.missed:
        print("missed:")
        for t in rep.missed:
            where = f"{t['file']}:{t['start_line']}"
            print(f"  {t['id']} {where} [{t['category']}/{t['severity']}] {t['description']}")
    if rep.false_positives:
        print("false positives (review: real issue missing from ground truth, or noise?):")
        for f in rep.false_positives:
            where = f"{f['file_path']}:{f['start_line']}"
            print(f"  {where} [{f['category']}/{f['severity']}] {f['rule_id']}: {f['title'][:70]}")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    rep = score(data["findings"] if isinstance(data, dict) else data)
    print_report(rep)
    out = Path(sys.argv[1]).with_suffix(".eval.csv")
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "value"])
        for k in ("recall", "vuln_recall", "precision", "f1", "severity_agreement"):
            w.writerow([k, f"{getattr(rep, k):.3f}"])
        w.writerow(["false_positives", len(rep.false_positives)])
        w.writerow(["missed", ";".join(t["id"] for t in rep.missed)])
    print(f"written {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
