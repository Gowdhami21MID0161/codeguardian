"""Phase 10 checkpoint against a running Orchestrator and a real GitHub test repository.

    python infra/phase10_check.py                       # step 1 only (no GitHub needed)
    python infra/phase10_check.py --owner <you> --repo codeguardian-demo --sqli-pr 1 --docs-pr 2

1. Unsigned / wrongly signed webhook -> 401.
2. The SQL-injection PR is blocked: check run "CodeGuardian AI" = failure with annotations,
   review REQUEST_CHANGES.
3. The docs-only PR is approved: check run = success, review APPROVE.
Scans are started through POST /github/{owner}/{repo}/pulls/{n}/scan (same path as the webhook, which
GitHub cannot reach on localhost unless you forward it, e.g. with smee). If the webhook already started
the scan for that head commit, the existing scan is reused.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

ok = True


AUTH = {"X-User": "phase10-check"}  # local dev; --token sends a bearer API key (deployed orchestrator)


def check(cond: bool, label: str) -> None:
    global ok
    ok &= bool(cond)
    print(f"   [{'PASS' if cond else 'FAIL'}] {label}")


def wait(base: str, sid: str) -> dict:
    for _ in range(900):
        s = httpx.get(f"{base}/scans/{sid}", headers=AUTH).json()
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(1)
    raise SystemExit(f"{sid} did not finish")


def scan_pr(base: str, owner: str, repo: str, number: int) -> dict:
    r = httpx.post(f"{base}/github/{owner}/{repo}/pulls/{number}/scan", headers=AUTH)
    if r.status_code != 202:
        raise SystemExit(f"PR #{number}: {r.status_code} {r.text[:300]}")
    info = r.json()
    s = wait(base, info["scan_id"])
    res = s.get("github_result") or {}
    reused = " (reused)" if info["duplicate"] else ""
    decision = (s.get("decision") or {}).get("decision")
    print(f"   PR #{number} head {info['head_sha'][:10]} -> {info['scan_id']}{reused}")
    print(f"     status={s['status']} decision={decision} check={res.get('conclusion')}")
    print(f"     review={res.get('review_event')} annotations={res.get('annotations')}")
    if s.get("neighbours"):
        print(f"     neighbours scanned: {s['neighbours']}")
    if s.get("errors"):
        print(f"     errors: {s['errors'][:3]}")
    return s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--owner")
    ap.add_argument("--repo")
    ap.add_argument("--sqli-pr", type=int)
    ap.add_argument("--docs-pr", type=int)
    ap.add_argument("--token", help="orchestrator API key (Phase 12); default: ORCHESTRATOR_API_TOKEN")
    a = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from common.config import get_settings

    token = a.token or (get_settings().orchestrator_api_token or None)
    if token:
        AUTH.clear()
        AUTH["Authorization"] = f"Bearer {token if isinstance(token, str) else token.get_secret_value()}"

    print("1) webhook signature")
    body = json.dumps({"action": "opened"}).encode()
    hdr = {
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "phase10-check",
        "Content-Type": "application/json",
    }
    r1 = httpx.post(f"{a.base}/webhooks/github", content=body, headers=hdr)
    r2 = httpx.post(
        f"{a.base}/webhooks/github",
        content=body,
        headers={**hdr, "X-Hub-Signature-256": "sha256=" + "0" * 64},
    )
    print(f"   unsigned -> {r1.status_code}, forged -> {r2.status_code}")
    check(r1.status_code == 401 and r2.status_code == 401, "unsigned / forged webhook rejected (401)")

    if a.owner and a.repo and a.sqli_pr:
        print(f"2) SQL injection PR #{a.sqli_pr}")
        s = scan_pr(a.base, a.owner, a.repo, a.sqli_pr)
        res = s.get("github_result") or {}
        check(s["decision"]["decision"] == "block", "gate decision BLOCK")
        check(
            res.get("conclusion") == "failure" and res.get("annotations", 0) > 0,
            "check failed, with annotations",
        )
        check(res.get("review_event") == "REQUEST_CHANGES", "review REQUEST_CHANGES")
    if a.owner and a.repo and a.docs_pr:
        print(f"3) docs-only PR #{a.docs_pr}")
        s = scan_pr(a.base, a.owner, a.repo, a.docs_pr)
        res = s.get("github_result") or {}
        check(s["decision"]["decision"] == "approve", "gate decision APPROVE")
        check(
            res.get("conclusion") == "success" and res.get("review_event") == "APPROVE",
            "check success, review APPROVE",
        )
    if a.owner and a.repo:
        print(f"\n   Open https://github.com/{a.owner}/{a.repo}/pulls to see both checks and reviews.")
    print(f"\nPhase 10 checkpoint {'PASSED' if ok else 'FAILED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
