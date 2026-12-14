"""Phase 3 checkpoint: call the running MCP servers over streamable HTTP.

Start the servers first (see mcp_servers/run_local.ps1), then:
    .\\.venv\\Scripts\\python.exe -m mcp_servers.smoke_test
"""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from common.config import ROOT, get_settings
from common.models import Finding

s = get_settings()
REPO_URL = s.repo_mcp_url or "http://127.0.0.1:8101/mcp"
ANALYSIS_URL = s.analysis_mcp_url or "http://127.0.0.1:8102/mcp"
GITHUB_URL = s.github_mcp_url or "http://127.0.0.1:8103/mcp"


async def call(session: ClientSession, tool: str, **args) -> dict:
    res = await session.call_tool(tool, args)
    if getattr(res, "isError", False) or getattr(res, "is_error", False):
        raise RuntimeError(f"{tool} failed: {res.content[0].text if res.content else res}")
    data = getattr(res, "structuredContent", None) or getattr(res, "structured_content", None)
    if data is None:
        data = json.loads(res.content[0].text)
    return data.get("result", data) if isinstance(data, dict) and set(data) == {"result"} else data


async def main() -> int:
    async with streamable_http_client(REPO_URL) as (r, w), ClientSession(r, w) as repo:
        await repo.initialize()
        tools = [t.name for t in (await repo.list_tools()).tools]
        print("repo-mcp tools     :", tools)
        cloned = await call(repo, "clone_repo", url=str(ROOT / "evaluation" / "seeded_repo"), name="seeded")
        print("clone_repo         :", cloned)
        files = await call(repo, "list_files", repo="seeded", pattern="**/*.py")
        print("list_files         :", files["total"], "python files")
        snippet = await call(repo, "read_file", repo="seeded", path="app/db/users.py", start=15, end=16)
        print("read_file 15-16    :\n   ", snippet["content"].replace("\n", "\n    "))
        try:
            await call(repo, "read_file", repo="seeded", path="../../pyproject.toml")
            print("path traversal     : NOT BLOCKED  <-- FAIL")
            return 1
        except RuntimeError:
            print("path traversal     : blocked")

    async with streamable_http_client(ANALYSIS_URL) as (r, w), ClientSession(r, w) as analysis:
        await analysis.initialize()
        print("analysis-mcp tools :", [t.name for t in (await analysis.list_tools()).tools])
        bandit = await call(analysis, "run_bandit", repo="seeded")
        findings = [Finding.model_validate(f) for f in bandit["findings"]]  # raises if not valid Finding JSON
        print(f"run_bandit         : ok={bandit['ok']} {len(findings)} findings, all valid Finding JSON")
        allr = await call(analysis, "run_all", repo="seeded")
        print(f"run_all            : ok={allr['ok']} total={allr['count']}")
        for tool, v in allr["by_tool"].items():
            print(f"    {tool:10} ok={v['ok']} count={v['count']} {v['errors'][:1]}")

    async with streamable_http_client(GITHUB_URL) as (r, w), ClientSession(r, w) as gh:
        await gh.initialize()
        print("github-mcp tools   :", [t.name for t in (await gh.list_tools()).tools])

    print("\nPhase 3 checkpoint PASSED" if allr["ok"] and bandit["ok"] else "\nPhase 3 checkpoint FAILED")
    return 0 if allr["ok"] and bandit["ok"] else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
