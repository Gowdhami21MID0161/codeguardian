"""Phase 9 checkpoint against the running compose stack (`docker compose up`).

    python infra/phase9_check.py            # needs ALLOW_DEBUG_HOOKS=true in the stack for step 2

1. One scan travels Orchestrator -> Scanner -> Validator -> Report -> Report Validator -> PR Gate,
   A2A only; the trace (GET /scans/{id} hops + every container's logs) carries one correlation id.
2. A report corrupted every time loops back and fails safely.
3. Agents refuse unauthenticated calls (checked from inside the compose network).
4. Stopping one agent -> retry once -> the scan fails closed.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 - fixed argv lists for docker compose
import sys
import time

import httpx

BASE, H = "http://127.0.0.1:8000", {"X-User": "dev1"}
PR = {"repo_url": "local:seeded_repo", "mode": "pr", "changed_files": ["app/db/users.py"]}
ok = True


def check(cond: bool, label: str) -> None:
    global ok
    ok &= cond
    print(f"   [{'PASS' if cond else 'FAIL'}] {label}")


SERVICES = ["orchestrator", "scanner-agent", "validator-agent", "report-agent", "report-validator-agent",
            "pr-gate-agent", "repo-mcp", "analysis-mcp"]  # fmt: skip


def docker(*args: str) -> str:
    """Plain docker on the compose containers (no compose-file interpolation, so no secret needed here)."""
    r = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8")  # noqa: S603,S607
    return r.stdout + r.stderr


def container(service: str) -> str:
    return f"codeguardian-{service}-1"


def run(body: dict) -> tuple[str, dict]:
    r = httpx.post(f"{BASE}/scans", json=body, headers=H)
    r.raise_for_status()
    sid = r.json()["scan_id"]
    for _ in range(600):
        s = httpx.get(f"{BASE}/scans/{sid}", headers=H).json()
        if s["status"] not in ("queued", "running"):
            return sid, s
        time.sleep(1)
    raise SystemExit(f"{sid} did not finish")


def trace_from_logs(sid: str) -> dict[str, list[str]]:
    seen: dict[str, list[str]] = {}
    for svc in SERVICES:
        for line in docker("logs", container(svc)).splitlines():
            if not line.startswith("{"):
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("scan_id") == sid and e.get("msg") in ("a2a request", "a2a hop"):
                seen.setdefault(svc, []).append(f"{e.get('agent')}.{e.get('skill')}")
    return seen


print("1) PR scan through all agents (A2A only)")
sid, s = run(PR)
path = [f"{h['agent']}.{h['skill']}" for h in s["hops"]]
print(f"   {sid}: status={s['status']} decision={s['decision']['decision']}")
for h in s["hops"]:
    print(
        f"     hop {h['agent']:<17} {h['skill']:<18} {h['transport']} {h['ms']:>5} ms"
        f"  cid={h['correlation_id']}"
    )
EXPECTED = ["scanner.static_scan", "validator.validate_findings", "report.build_report",
            "report-validator.validate_report", "pr-gate.decide_pr"]  # fmt: skip
check(path == EXPECTED, "hops in order, every agent")
check({h["correlation_id"] for h in s["hops"]} == {sid} and all(h["transport"] == "a2a" for h in s["hops"]),
      "one correlation id, transport a2a")  # fmt: skip
logs = trace_from_logs(sid)
for svc, entries in sorted(logs.items()):
    print(f"     logs {svc:<26} {', '.join(entries)}")
check({"scanner-agent", "validator-agent", "report-agent", "report-validator-agent", "pr-gate-agent"}
      <= set(logs), "each agent container logged its request under this scan_id")  # fmt: skip

print("2) report corrupted every time")
sid2, s2 = run({"repo_url": "local:seeded_repo", "debug_corrupt_report": "always"})
skills = [h["skill"] for h in s2["hops"]]
print(f"   {sid2}: status={s2['status']} attempts={s2['report_attempts']} build/validate calls="
      f"{skills.count('build_report')}/{skills.count('validate_report')}")  # fmt: skip
check(s2["status"] == "failed" and s2["report_attempts"] == 3, "loops back twice, then fails")
check(httpx.get(f"{BASE}/scans/{sid2}/report", headers=H).status_code == 409, "no report published")

print("3) agents refuse calls without the Orchestrator's token (from inside the network)")
probe = (
    "import httpx;"
    "r1=httpx.post('http://scanner-agent:8201/a2a',json={'jsonrpc':'2.0','id':1,'method':'SendMessage','params':{}});"
    "r2=httpx.post('http://pr-gate-agent:8205/a2a',json={},headers={'Authorization':'Bearer forged.token'});"
    "c=httpx.get('http://scanner-agent:8201/.well-known/agent-card.json').json();"
    "print(r1.status_code,r2.status_code,c['name'],[s['id'] for s in c['skills']])"
)
out = docker("exec", container("orchestrator"), "python", "-c", probe).strip()
print(f"   {out}")
check(out.startswith("401 401 scanner"), "no token -> 401, forged token -> 401; card is public")
try:
    httpx.get("http://127.0.0.1:8201/health", timeout=2)
    check(False, "agents not reachable from the host")
except httpx.HTTPError:
    check(True, "agents not reachable from the host (no published port)")

print("4) stop validator-agent -> retry once -> fail closed")
docker("stop", container("validator-agent"))
try:
    sid4, s4 = run(PR)
    bad = [h for h in s4["hops"] if not h["ok"]]
    print(f"   {sid4}: status={s4['status']} decision={s4['decision']['decision']} "
          f"fail_closed={s4['decision']['fail_closed']}")  # fmt: skip
    print(f"   error: {(s4['errors'] or ['-'])[0][:150]}")
    check(s4["status"] == "failed" and s4["decision"]["fail_closed"], "PR blocked, fail closed")
    check(
        bool(bad) and bad[0]["agent"] == "validator" and bad[0]["attempts"] == 2, "validator call tried twice"
    )
finally:
    docker("start", container("validator-agent"))

print(f"\nPhase 9 checkpoint {'PASSED' if ok else 'FAILED'}")
sys.exit(0 if ok else 1)
