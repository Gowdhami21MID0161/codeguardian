"""How the scanner reaches its tools: over MCP (repo-mcp, analysis-mcp) or in-process for local runs/tests.

langchain-mcp-adapters is not used: it pins mcp<2, which would downgrade our MCP SDK (same trap as
semgrep). The MCP calls are made directly with the official client instead.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from collections.abc import AsyncIterator
from typing import Any, Protocol

from common.config import Settings


class ToolError(RuntimeError):
    pass


class Toolbox(Protocol):
    async def clone_repo(self, url: str, ref: str = "main", name: str | None = None) -> dict: ...
    async def list_files(self, repo: str, pattern: str = "**/*") -> dict: ...
    async def read_file(self, repo: str, path: str, start: int = 1, end: int = 200) -> dict: ...
    async def search_code(self, repo: str, query: str, glob: str = "**/*.py") -> dict: ...
    async def run_all(self, repo: str) -> dict: ...
    async def remove_repo(self, repo: str) -> dict: ...


class LocalToolbox:
    """Same tool logic as the MCP servers, called in-process (local runs and tests)."""

    def __init__(self, settings: Settings):
        from mcp_servers.analysis_mcp.tools import AnalysisTools
        from mcp_servers.repo_mcp.tools import RepoTools

        self.repo = RepoTools(settings)
        self.analysis = AnalysisTools(settings)

    async def clone_repo(self, url: str, ref: str = "main", name: str | None = None) -> dict:
        return await asyncio.to_thread(self.repo.clone_repo, url, ref, name)

    async def list_files(self, repo: str, pattern: str = "**/*") -> dict:
        return await asyncio.to_thread(self.repo.list_files, repo, pattern)

    async def read_file(self, repo: str, path: str, start: int = 1, end: int = 200) -> dict:
        return await asyncio.to_thread(self.repo.read_file, repo, path, start, end)

    async def search_code(self, repo: str, query: str, glob: str = "**/*.py") -> dict:
        return await asyncio.to_thread(self.repo.search_code, repo, query, glob)

    async def run_all(self, repo: str) -> dict:
        return await asyncio.to_thread(self.analysis.run_all, repo)

    async def remove_repo(self, repo: str) -> dict:
        return await asyncio.to_thread(self.repo.remove_repo, repo)


class McpToolbox:
    """Calls repo-mcp and analysis-mcp over streamable HTTP. Use as an async context manager."""

    def __init__(self, repo_url: str, analysis_url: str, timeout: float = 600):
        self.urls = {"repo": repo_url, "analysis": analysis_url}
        self.timeout = timeout
        self._sessions: dict[str, Any] = {}
        self._stack: contextlib.AsyncExitStack | None = None

    async def __aenter__(self) -> McpToolbox:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        self._stack = contextlib.AsyncExitStack()
        for name, url in self.urls.items():
            read, write = await self._stack.enter_async_context(streamable_http_client(url))
            session = await self._stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            self._sessions[name] = session
        return self

    async def __aexit__(self, *exc) -> None:
        if self._stack:
            await self._stack.aclose()

    async def _call(self, server: str, tool: str, **args) -> dict:
        res = await asyncio.wait_for(self._sessions[server].call_tool(tool, args), self.timeout)
        if getattr(res, "isError", False) or getattr(res, "is_error", False):
            raise ToolError(f"{server}.{tool}: {res.content[0].text if res.content else 'error'}")
        data = getattr(res, "structuredContent", None) or getattr(res, "structured_content", None)
        if data is None:
            data = json.loads(res.content[0].text)
        return data["result"] if isinstance(data, dict) and set(data) == {"result"} else data

    async def clone_repo(self, url: str, ref: str = "main", name: str | None = None) -> dict:
        return await self._call("repo", "clone_repo", url=url, ref=ref, name=name)

    async def list_files(self, repo: str, pattern: str = "**/*") -> dict:
        return await self._call("repo", "list_files", repo=repo, pattern=pattern)

    async def read_file(self, repo: str, path: str, start: int = 1, end: int = 200) -> dict:
        return await self._call("repo", "read_file", repo=repo, path=path, start=start, end=end)

    async def search_code(self, repo: str, query: str, glob: str = "**/*.py") -> dict:
        return await self._call("repo", "search_code", repo=repo, query=query, glob=glob)

    async def run_all(self, repo: str) -> dict:
        return await self._call("analysis", "run_all", repo=repo)

    async def remove_repo(self, repo: str) -> dict:
        return await self._call("repo", "remove_repo", repo=repo)


_PREFIX = re.compile(r"^\d+: ?")


async def read_lines(tb: Toolbox, repo: str, path: str) -> list[str]:
    """Whole file as a list of lines (read_file is capped, so page through it), line-number prefix removed."""
    out: list[str] = []
    start, total = 1, None
    while total is None or start <= total:
        r = await tb.read_file(repo, path, start, start + 399)
        total = r["total_lines"]
        if total == 0:
            break
        out += [_PREFIX.sub("", ln, count=1) for ln in r["content"].split("\n")]
        start = r["end"] + 1
    return out


@contextlib.asynccontextmanager
async def open_toolbox(settings: Settings, use_mcp: bool) -> AsyncIterator[Toolbox]:
    if use_mcp:
        async with McpToolbox(
            settings.repo_mcp_url or "http://127.0.0.1:8101/mcp",
            settings.analysis_mcp_url or "http://127.0.0.1:8102/mcp",
            timeout=settings.tool_timeout_seconds,
        ) as tb:
            yield tb
    else:
        yield LocalToolbox(settings)
