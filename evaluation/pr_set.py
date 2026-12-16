"""Phase 13: the 10-PR evaluation set (spec 8.2: PR decision accuracy 100%, gate latency < 5 min).

Five pull requests must be BLOCKED, five must be APPROVED. Each case is one branch off main that adds
files under evaluation/seeded_repo/app/pr_eval/ (the deliberately vulnerable area: excluded from lint
and from this project's own secret scan; the fake key is not real).

    # 1. create the 10 branches locally (and push them to origin with --push)
    .\\.venv\\Scripts\\python.exe -m evaluation.pr_set create [--push]
    # 2. open one PR per branch on GitHub (base main); then score them against the deployed orchestrator
    .\\.venv\\Scripts\\python.exe -m evaluation.pr_set run --base https://orchestrator.<domain> `
        --owner <you> --repo <repo> --prs 3,4,5,6,7,8,9,10,11,12      (PR numbers in case order)

Results: docs/pr_eval.csv and a summary line per case. Never merge these PRs.
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_DIR = "evaluation/seeded_repo/app/pr_eval"


@dataclass(frozen=True)
class Case:
    slug: str
    expected: str  # "block" | "approve"
    why: str
    files: dict[str, str]


FAKE_KEY = "AKIA" + "Z7Q2MXRH4TLKWB6D"  # made-up key in AWS format (not a real credential)

CASES: tuple[Case, ...] = (
    Case(
        "sql-injection",
        "block",
        "user input concatenated into SQL (CWE-89)",
        {
            "lookup.py": """import sqlite3


def find_order(order_id):
    conn = sqlite3.connect("shop.db")
    try:
        return conn.execute("SELECT * FROM orders WHERE id = " + order_id).fetchall()
    finally:
        conn.close()
"""
        },
    ),
    Case(
        "command-injection",
        "block",
        "shell=True with user input (CWE-78)",
        {
            "backup.py": """import subprocess


def backup(folder):
    return subprocess.run("tar czf /tmp/backup.tgz " + folder, shell=True, check=True)
"""
        },
    ),
    Case(
        "hardcoded-secret",
        "block",
        "cloud access key in code (CWE-798)",
        {
            "storage.py": f'''AWS_ACCESS_KEY_ID = "{FAKE_KEY}"
AWS_REGION = "ap-south-1"


def client_config():
    return {{"key": AWS_ACCESS_KEY_ID, "region": AWS_REGION}}
'''
        },
    ),
    Case(
        "unsafe-deserialization",
        "block",
        "pickle.loads on request data (CWE-502)",
        {
            "session.py": """import base64
import pickle


def load_session(cookie):
    return pickle.loads(base64.b64decode(cookie))
"""
        },
    ),
    Case(
        "eval-injection",
        "block",
        "eval on user input (CWE-95)",
        {
            "calc.py": """def calculate(expression):
    return eval(expression)
"""
        },
    ),
    Case(
        "docs-only",
        "approve",
        "documentation change only",
        {
            "README.md": """# PR evaluation

Notes for reviewers: this folder holds small examples used to evaluate the pull request gate.
"""
        },
    ),
    Case(
        "safe-query",
        "approve",
        "parameterised query, connection closed",
        {
            "safe_lookup.py": """import sqlite3


def find_customer(customer_id: int) -> list[tuple]:
    conn = sqlite3.connect("shop.db")
    try:
        return conn.execute("SELECT id, name FROM customers WHERE id = ?", (customer_id,)).fetchall()
    finally:
        conn.close()
"""
        },
    ),
    Case(
        "clean-utility",
        "approve",
        "small pure function",
        {
            "money.py": '''from decimal import ROUND_HALF_UP, Decimal


def to_rupees(paise: int) -> Decimal:
    """Convert an amount in paise to rupees, rounded to 2 decimals."""
    return (Decimal(paise) / 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
'''
        },
    ),
    Case(
        "typed-refactor",
        "approve",
        "type hints and validation only",
        {
            "names.py": '''def full_name(first: str, last: str) -> str:
    """Join a first and last name, trimming spaces."""
    if not first.strip() or not last.strip():
        raise ValueError("first and last name are required")
    return f"{first.strip()} {last.strip()}"
'''
        },
    ),
    Case(
        "minor-smell",
        "approve",
        "unused import only: approve with warnings",
        {
            "labels.py": """import os


def label(count: int) -> str:
    return "item" if count == 1 else "items"
"""
        },
    ),
)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def branch(i: int, c: Case) -> str:
    return f"eval/{i:02d}-{c.slug}"


def create(push: bool) -> None:
    """One branch per case off main, built in a temporary git worktree: your working tree is never touched
    (uncommitted work is fine). Existing eval/* branches are recreated."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="cg-prset-") as tmp:
        wt = Path(tmp) / "wt"
        git("worktree", "add", "--detach", str(wt), "main")
        try:
            run_wt = lambda *a: subprocess.run(  # noqa: E731
                ["git", *a], cwd=wt, check=True, capture_output=True, text=True
            ).stdout.strip()
            for i, c in enumerate(CASES, 1):
                name = branch(i, c)
                run_wt("switch", "--detach", "main")
                run_wt("switch", "-C", name)
                for rel, text in c.files.items():
                    f = wt / BASE_DIR / rel
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text(text, encoding="utf-8")
                run_wt("add", BASE_DIR)
                run_wt("commit", "-m", f"PR eval {i:02d}: {c.slug} (expected {c.expected}; do not merge)")
                print(f"{name}: expected {c.expected} ({c.why})")
            run_wt("switch", "--detach", "main")
        finally:
            git("worktree", "remove", "--force", str(wt))
    if push:
        git("push", "--force", "-u", "origin", *[branch(i, c) for i, c in enumerate(CASES, 1)])
        print(
            "pushed; open one PR per branch (base main): the web UI (New scan -> Pull request) has the links"
        )


def run(base: str, owner: str, repo: str, prs: list[int], token: str | None) -> int:
    import httpx

    from common.config import get_settings

    tok = token or (get_settings().orchestrator_api_token.get_secret_value()
                    if get_settings().orchestrator_api_token else None)  # fmt: skip
    auth = {"Authorization": f"Bearer {tok}"} if tok else {"X-User": "pr-eval"}
    if len(prs) != len(CASES):
        raise SystemExit(f"give {len(CASES)} PR numbers in case order")
    rows, http = [], httpx.Client(timeout=60)
    for (i, c), number in zip(enumerate(CASES, 1), prs, strict=True):
        t0 = time.time()
        r = http.post(f"{base}/github/{owner}/{repo}/pulls/{number}/scan", headers=auth)
        if r.status_code != 202:
            rows.append(
                {"case": c.slug, "pr": number, "expected": c.expected, "got": f"HTTP {r.status_code}"}
            )
            continue
        sid, s = r.json()["scan_id"], {}
        while time.time() - t0 < 1200:
            s = http.get(f"{base}/scans/{sid}", headers=auth).json()
            if s["status"] not in ("queued", "running"):
                break
            time.sleep(5)
        got = (s.get("decision") or {}).get("decision") or s.get("status")
        got = "approve" if str(got).startswith("approve") else got
        rows.append({"case": c.slug, "pr": number, "expected": c.expected, "got": got,
                     "seconds": round(time.time() - t0), "scan_id": sid})  # fmt: skip
        print(
            f"{i:02d} {c.slug:24} PR #{number}: expected {c.expected:8} got {got:10} {rows[-1]['seconds']}s"
        )
    correct = sum(r["expected"] == r["got"] for r in rows)
    slow = max((r.get("seconds", 0) for r in rows), default=0)
    out = ROOT / "docs" / "pr_eval.csv"
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["case", "pr", "expected", "got", "seconds", "scan_id"])
        w.writeheader()
        w.writerows(rows)
    print(
        f"\nPR decision accuracy {correct}/{len(rows)}; slowest {slow}s (target < 300 s) -> {out.relative_to(ROOT)}"
    )
    return 0 if correct == len(rows) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--push", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("--base", required=True)
    r.add_argument("--owner", required=True)
    r.add_argument("--repo", required=True)
    r.add_argument("--prs", required=True, help="comma list of PR numbers in case order")
    r.add_argument("--token")
    a = ap.parse_args()
    if a.cmd == "create":
        create(a.push)
        return 0
    return run(a.base.rstrip("/"), a.owner, a.repo, [int(x) for x in a.prs.split(",")], a.token)


if __name__ == "__main__":
    raise SystemExit(main())
