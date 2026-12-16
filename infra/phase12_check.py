"""Phase 12 checkpoint against the deployed orchestrator (Azure Container Apps).

    .\\.venv\\Scripts\\python.exe infra\\phase12_check.py --url https://orchestrator.<env-domain>
        [--repo https://github.com/<owner>/<repo>]      full scan through all 9 services (LLM on)

The API key comes from ORCHESTRATOR_API_TOKEN in .env (the token part of the Key Vault secret api-keys).
Then the Phase 10 PR test runs against the same URL:
    .\\.venv\\Scripts\\python.exe infra\\phase10_check.py --base <url> --owner .. --repo .. --sqli-pr N --docs-pr M
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.config import get_settings  # noqa: E402

ok = True


def check(cond: bool, label: str) -> None:
    global ok
    ok &= bool(cond)
    print(f"   [{'PASS' if cond else 'FAIL'}] {label}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="https://orchestrator.<environment default domain>")
    ap.add_argument("--repo", help="GitHub repo URL to scan end to end (must be an allowed owner)")
    ap.add_argument("--timeout", type=int, default=1500)
    a = ap.parse_args()
    base = a.url.rstrip("/")
    token = get_settings().orchestrator_api_token
    if not token:
        raise SystemExit(
            "Set ORCHESTRATOR_API_TOKEN in .env (the token you put in the Key Vault secret api-keys)"
        )
    auth = {"Authorization": f"Bearer {token.get_secret_value()}"}
    http = httpx.Client(timeout=30)

    print("1) public endpoint")
    check(http.get(f"{base}/health").status_code == 200, "orchestrator /health over HTTPS")
    check(urlparse(base).scheme == "https", "public URL is HTTPS")

    print("2) authentication (fail closed)")
    check(http.post(f"{base}/scans", json={"repo_url": "https://github.com/x/y"}).status_code == 401,
          "POST /scans without API key -> 401")  # fmt: skip
    check(http.post(f"{base}/scans", json={"repo_url": "https://github.com/x/y"},
                    headers={"X-User": "admin"}).status_code == 401, "X-User header is not accepted in Azure")  # fmt: skip
    check(http.post(f"{base}/scans", json={"repo_url": "https://github.com/x/y"},
                    headers={"Authorization": "Bearer wrong-token-wrong-token-xx"}).status_code == 401,
          "wrong API key -> 401")  # fmt: skip
    r = http.post(f"{base}/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "pull_request",
                  "X-GitHub-Delivery": "phase12-check", "Content-Type": "application/json"})  # fmt: skip
    check(r.status_code == 401, f"unsigned GitHub webhook -> 401 (got {r.status_code})")

    print("3) only the orchestrator is reachable from the internet")
    first, domain = urlparse(base).hostname.split(".", 1)
    prefix = first.removesuffix("orchestrator")  # e.g. "gw-" in a shared resource group
    for app in ("scanner-agent", "repo-mcp", "analysis-mcp", "github-mcp", "pr-gate-agent"):
        try:
            code = http.get(f"https://{prefix}{app}.{domain}/health").status_code
            reachable = code == 200
        except httpx.HTTPError:
            reachable = False
        check(not reachable, f"{app} not publicly reachable")

    print("4) debug hooks are off")
    r = http.post(f"{base}/scans", json={"repo_url": "https://github.com/x/y", "debug_corrupt_report": "once"},
                  headers=auth)  # fmt: skip
    check(r.status_code in (403, 422), f"debug_corrupt_report refused ({r.status_code})")

    if a.repo:
        print(f"5) end-to-end scan of {a.repo} (managed identity -> OpenAI, Search, Cosmos, Blob; A2A + MCP)")
        r = http.post(f"{base}/scans", json={"repo_url": a.repo}, headers=auth)
        check(r.status_code == 202, f"scan accepted ({r.status_code} {r.text[:200]})")
        if r.status_code == 202:
            sid, t0, s = r.json()["scan_id"], time.time(), {}
            while time.time() - t0 < a.timeout:
                s = http.get(f"{base}/scans/{sid}", headers=auth).json()
                if s["status"] not in ("queued", "running"):
                    break
                time.sleep(5)
            took = time.time() - t0
            hops = s.get("hops") or []
            print(f"   {sid}: status={s.get('status')} in {took:.0f}s, hops={len(hops)}")
            for h in hops[:12]:
                print(
                    f"     {h.get('agent', '?'):>18}.{h.get('skill', '?'):<16} {h.get('ms', '?')} ms ok={h.get('ok')}"
                )
            if s.get("errors"):
                print(f"   errors: {s['errors'][:3]}")
            check(s.get("status") in ("approved", "passed", "blocked"), "scan finished (not failed closed)")
            rep = http.get(f"{base}/scans/{sid}/report", headers=auth)
            check(rep.status_code == 200, "validated report available")
            if rep.status_code == 200:
                body = rep.json()
                n = len(body.get("findings", []))
                print(f"   report: {n} findings, url={s.get('report_url') or '-'}")
                check(
                    ".blob.core.windows.net" in str(s.get("report_url") or ""),
                    "report stored in Blob Storage",
                )
                h = http.get(f"{base}/scans/{sid}/report?format=html", headers=auth)
                p = http.get(f"{base}/scans/{sid}/report?format=pdf", headers=auth)
                check(
                    h.status_code == 200 and "9. Validation record" in h.text, "HTML report (spec section 7)"
                )
                check(p.status_code == 200 and p.content[:5] == b"%PDF-", "PDF report")
                sim = http.get(f"{base}/memory/similar", params={"q": "SQL injection"}, headers=auth)
                check(sim.status_code == 200 and sim.json().get("backend") == "search",
                      f"semantic memory on AI Search ({len(sim.json().get('results', [])) if sim.status_code == 200 else sim.status_code} hits)")  # fmt: skip

    print("\nPhase 12 checkpoint " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
