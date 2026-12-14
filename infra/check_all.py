"""Run every phase's checkpoint the configured resources allow; say what is missing for the rest.

    python infra/check_all.py                  # offline checks + every live check that is configured
    python infra/check_all.py --docker         # also Phase 9 on docker compose (slow)
    python infra/check_all.py --only 1 4 7     # some phases
    python infra/check_all.py --github-owner <you> --github-repo codeguardian-demo --sqli-pr 1 --docs-pr 2

Each check runs as its own process; full output is saved under evaluation/results/checks/.
Nothing here creates Azure or GitHub resources.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from common.config import get_settings  # noqa: E402

PY = str(ROOT / ".venv" / "Scripts" / "python.exe") if os.name == "nt" else sys.executable
LOGS = ROOT / "evaluation" / "results" / "checks"
OFFLINE = {"USE_LLM": "false", "MEMORY_BACKEND": "memory", "REPO_ALLOW_LOCAL": "true",
           "REPO_LOCAL_SOURCE_ROOT": str(ROOT / "evaluation"), "LOG_LEVEL": "WARNING"}  # fmt: skip


@dataclass
class Check:
    phase: int
    name: str
    cmd: list[str]
    needs: list[str] = field(default_factory=list)  # prerequisite keys, see PREREQS
    env: dict[str, str] = field(default_factory=dict)
    marker: str | None = None  # text that must appear in the output
    timeout: int = 900


def _ok(cmd: list[str], timeout: int = 60) -> bool:
    try:
        return (
            subprocess.run(cmd, capture_output=True, timeout=timeout, shell=os.name == "nt").returncode == 0
        )
    except Exception:  # noqa: BLE001
        return False


def find_gitleaks() -> str | None:
    if os.environ.get("GITLEAKS_BIN"):
        return os.environ["GITLEAKS_BIN"]
    if shutil.which("gitleaks"):
        return shutil.which("gitleaks")
    cache = Path.home() / ".cache" / "pre-commit"
    hits = list(cache.rglob("gitleaks.exe" if os.name == "nt" else "gitleaks")) if cache.exists() else []
    return str(hits[0]) if hits else None


def prereqs(a) -> dict[str, str | None]:
    """key -> None if satisfied, else what the user has to do."""
    s = get_settings()
    az = _ok(["az", "account", "show"])
    gl = find_gitleaks()
    sp = bool(s.azure_tenant_id and s.azure_client_id and s.azure_client_secret)
    entra = az or sp
    return {
        "aoai_auth": None if entra or s.aoai_api_key else "paste AOAI_API_KEY (Foundry resource -> Keys and Endpoint)",
        "search_auth": None if entra or s.search_api_key else "paste SEARCH_API_KEY (AI Search -> Keys, admin key)",
        "cosmos_auth": None if entra or s.cosmos_key else "paste COSMOS_KEY (Cosmos DB -> Keys, primary key)",
        "foundry_auth": None if entra else "Foundry agents need Entra ID: set AZURE_TENANT_ID / AZURE_CLIENT_ID / "
        "AZURE_CLIENT_SECRET (App registration) with role Azure AI User",
        "aoai": None if s.aoai_endpoint else "set AOAI_ENDPOINT (Foundry resource endpoint)",
        "search": None if s.search_endpoint else "create AI Search (Basic, RBAC on), set SEARCH_ENDPOINT",
        "index": None if s.search_endpoint and _index_exists() else "run `python -m rag.ingest` (Phase 4)",
        "cosmos": None if s.cosmos_endpoint else "set COSMOS_ENDPOINT",
        "foundry": None if s.foundry_project_endpoint else "set FOUNDRY_PROJECT_ENDPOINT (Foundry project endpoint)",
        "github": None if (s.github_app_id and s.github_installation_id and (s.github_private_key or
                           (s.github_private_key_path and Path(ROOT, s.github_private_key_path).exists())))
        else "create the GitHub App, set GITHUB_APP_ID / GITHUB_INSTALLATION_ID / key file (Phase 10 guide)",
        "github_args": None if a.github_owner and a.github_repo and a.sqli_pr and a.docs_pr
        else "pass --github-owner --github-repo --sqli-pr --docs-pr",
        "gitleaks": None if gl else "gitleaks binary not found (run pre-commit once, or set GITLEAKS_BIN)",
        "tools": None if (ROOT / ".venv-tools").exists() else "create .venv-tools (requirements-tools.txt)",
        "docker": None if a.docker and _ok(["docker", "info"], 30) else "pass --docker (Docker Desktop running)",
    }  # fmt: skip


def _index_exists() -> bool:
    try:
        from azure.search.documents.indexes import SearchIndexClient

        from common.azure_clients import search_credential

        s = get_settings()
        SearchIndexClient(s.search_endpoint, search_credential()).get_index(s.search_index)
        return True
    except Exception:  # noqa: BLE001
        return False


def checks(a) -> list[Check]:
    m = [PY, "-m"]
    pt = [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    seeded = "evaluation/seeded_repo"
    c = [
        Check(1, "Azure OpenAI chat + embeddings", [PY, "infra/test_chat.py"], ["aoai_auth", "aoai"],
              marker="PASSED"),
        Check(2, "skeleton: models, config, logging, lint", [*pt, "tests/test_models.py", "tests/test_common.py",
              "tests/test_sandbox.py"]),
        Check(2, "ruff", [str(ROOT / ".venv" / "Scripts" / "ruff.exe"), "check", "."]),
        Check(3, "MCP servers over HTTP (smoke test)", ["<mcp>"], ["gitleaks", "tools"], env=OFFLINE),
        Check(3, "MCP tools unit + analyser integration", [*pt, "tests/test_repo_mcp.py", "tests/test_github_mcp.py",
              "tests/test_normalisers.py", "tests/test_analysis_integration.py",
              "tests/test_analysis_failclosed.py"], ["gitleaks", "tools"]),
        Check(4, "RAG chunking + offline retrieval", [*pt, "tests/test_rag.py"]),
        Check(4, "RAG ingest dry run", [*m, "rag.ingest", "--dry-run"]),
        Check(4, "RAG eval on Azure AI Search (>= 9/10)", [*m, "evaluation.rag_eval"], ["aoai_auth", "search_auth", "aoai", "search", "index"],
              marker="PASS"),
        Check(5, "scanner unit tests", [*pt, "tests/test_scanner.py"], ["gitleaks", "tools"]),
        Check(5, "scanner live (LLM + RAG), recall vs ground truth", [*m, "services.scanner_agent.run", "--local",
              seeded, "--evaluate"], ["aoai_auth", "search_auth", "aoai", "search", "index", "gitleaks", "tools"],
              env={**OFFLINE, "USE_LLM": "true"}),
        Check(6, "validators offline: corrupted report caught + rebuilt", [*m, "services.validator_agent.run",
              "--local", seeded, "--no-llm", "--corrupt"], ["gitleaks", "tools"], env=OFFLINE, marker="APPROVED"),
        Check(6, "validators live: false positives drop vs Phase 5", [*m, "services.validator_agent.run", "--local",
              seeded], ["aoai_auth", "search_auth", "aoai", "search", "index", "gitleaks", "tools"], env={**OFFLINE, "USE_LLM": "true"}),
        Check(7, "memory offline (in-memory backend)", [*m, "memory.demo", "--backend", "memory", "--no-llm"],
              ["gitleaks", "tools"], env=OFFLINE, marker="PASSED"),
        Check(7, "memory on Cosmos DB", [*m, "memory.demo", "--backend", "cosmos", "--no-llm"],
              ["cosmos_auth", "cosmos", "gitleaks", "tools"], env={**OFFLINE, "MEMORY_BACKEND": "cosmos"}, marker="PASSED"),
        Check(8, "LangGraph orchestration over HTTP API", [*pt, "tests/test_orchestrator.py", "tests/test_memory.py",
              "tests/test_validation.py"], ["gitleaks", "tools"]),
        Check(9, "A2A agents (in-process fleet of real servers)", [*pt, "tests/test_a2a.py"], ["gitleaks", "tools"]),
        Check(9, "A2A on docker compose (8+1 containers)", ["<compose>"], ["docker"], timeout=1800),
        Check(10, "PR gate offline (fake GitHub)", [*pt, "tests/test_pr_gate.py"], ["gitleaks", "tools"]),
        Check(10, "PR gate live on your GitHub repo", ["<github>"], ["github", "github_args", "gitleaks", "tools"],
              timeout=1800),
        Check(11, "Foundry adapter + MAF agent/workflows offline", [*pt, "tests/test_maf.py"], ["gitleaks", "tools"]),
        Check(11, "MAF sequential vs concurrent on seeded repo", [*m, "services.maf.run", "--local", seeded],
              ["gitleaks", "tools"], env=OFFLINE, marker="decision=block"),
        Check(11, "Foundry-hosted report validator (publish + good/corrupt)", [PY, "infra/phase11_foundry_agent.py"],
              ["foundry_auth", "aoai_auth", "foundry", "aoai"], marker="OK"),
    ]  # fmt: skip
    if a.only:
        c = [x for x in c if x.phase in a.only]
    return c


def _wait_port(port: int, seconds: float = 60) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.5)
    return False


def _run(cmd, env, timeout) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace")  # fmt: skip
    return p.returncode, p.stdout + p.stderr


def run_special(kind: str, env: dict, a, timeout: int) -> tuple[int, str]:
    if kind == "<mcp>":  # start the three servers (our own processes), smoke test, stop them
        procs = [subprocess.Popen([PY, "-m", f"mcp_servers.{n}.server", "--port", str(p)], cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                 for n, p in (("repo_mcp", 8101), ("analysis_mcp", 8102), ("github_mcp", 8103))]  # fmt: skip
        try:
            if not all(_wait_port(p) for p in (8101, 8102, 8103)):
                return 1, "MCP servers did not start on 8101-8103 (port in use?)"
            return _run([PY, "-m", "mcp_servers.smoke_test"], env, timeout)
        finally:
            for pr in procs:
                pr.terminate()
    if kind == "<compose>":
        # USE_LLM=false: compose would otherwise take USE_LLM from .env, and containers have no Azure identity
        env = {**env, "A2A_AUTH_SECRET": secrets.token_urlsafe(32), "ALLOW_DEBUG_HOOKS": "true", "USE_LLM": "false",
               "WEBHOOK_SECRET": secrets.token_urlsafe(32)}  # fmt: skip
        code, out = _run(
            ["docker", "compose", "up", "--build", "-d", "--wait", "--wait-timeout", "300"], env, timeout
        )
        try:
            if code != 0:
                return code, out
            c2, o2 = _run([PY, "infra/phase9_check.py"], env, timeout)
            c3, o3 = _run([PY, "infra/phase10_check.py"], env, 120)  # webhook rejects unsigned calls
            return (c2 or c3), out[-2000:] + o2 + o3
        finally:
            _run(["docker", "compose", "down"], env, 300)
    if kind == "<github>":
        env = {**env, "USE_LLM": "false", "MEMORY_BACKEND": "memory"}
        srv = subprocess.Popen([PY, "-m", "uvicorn", "services.orchestrator.app:app", "--port", "8000"], cwd=ROOT,
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # fmt: skip
        try:
            if not _wait_port(8000, 90):
                return 1, "orchestrator did not start on 8000"
            return _run([PY, "infra/phase10_check.py", "--owner", a.github_owner, "--repo", a.github_repo,
                         "--sqli-pr", str(a.sqli_pr), "--docs-pr", str(a.docs_pr)], env, timeout)  # fmt: skip
        finally:
            srv.terminate()
    raise ValueError(kind)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int, nargs="+")
    ap.add_argument("--docker", action="store_true")
    ap.add_argument("--github-owner")
    ap.add_argument("--github-repo")
    ap.add_argument("--sqli-pr", type=int)
    ap.add_argument("--docs-pr", type=int)
    a = ap.parse_args()

    pre = prereqs(a)
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    if gl := find_gitleaks():
        env["GITLEAKS_BIN"] = gl
    LOGS.mkdir(parents=True, exist_ok=True)
    rows = []
    for c in checks(a):
        missing = [pre[n] for n in c.needs if pre[n]]
        if missing:
            rows.append((c, "SKIP", "; ".join(dict.fromkeys(missing)), 0.0))
            print(f"[SKIP] P{c.phase} {c.name}", flush=True)
            continue
        t0 = time.time()
        try:
            e = {**env, **c.env}
            code, out = (
                run_special(c.cmd[0], e, a, c.timeout)
                if c.cmd[0].startswith("<")
                else _run(c.cmd, e, c.timeout)
            )  # noqa: E501
        except subprocess.TimeoutExpired:
            code, out = 1, f"timed out after {c.timeout}s"
        ok = code == 0 and (c.marker is None or c.marker in out)
        tail = [ln for ln in out.strip().splitlines() if ln.strip() and not ln.startswith("{")][-1:] or [""]
        log = LOGS / f"p{c.phase:02d}_{abs(hash(c.name)) % 10_000:04d}.log"
        log.write_text(out, encoding="utf-8")
        rows.append((c, "PASS" if ok else "FAIL", tail[0][:110] if ok else f"see {log.relative_to(ROOT)}",
                     time.time() - t0))  # fmt: skip
        print(f"[{'PASS' if ok else 'FAIL'}] P{c.phase} {c.name} ({time.time() - t0:.0f}s)", flush=True)

    print("\n| Phase | Check | Result | Detail |\n|---|---|---|---|")
    for c, res, detail, _ in rows:
        print(f"| {c.phase} | {c.name} | {res} | {detail} |")
    fails = sum(r == "FAIL" for _, r, _, _ in rows)
    skips = sum(r == "SKIP" for _, r, _, _ in rows)
    print(f"\n{len(rows) - fails - skips} passed, {fails} failed, {skips} skipped (missing resources above)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
