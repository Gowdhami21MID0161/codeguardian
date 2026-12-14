"""Async access to GitHub for the PR gate: in-process client (dev/tests) or github-mcp over MCP.

read_only=True  -> the Orchestrator's view: PR metadata and files; every write is refused.
read_only=False -> the PR Gate's view: also check runs and reviews (separate write-scoped token).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from typing import Any, Protocol

from common.config import Settings
from common.github_app import read_token_provider, write_token_provider
from mcp_servers.github_mcp.client import GitHubClient


class GitHubPort(Protocol):
    async def get_pr(self, owner: str, repo: str, number: int) -> dict: ...
    async def get_pr_files(self, owner: str, repo: str, number: int) -> dict: ...
    async def create_check_run(
        self, owner: str, repo: str, head_sha: str, name: str, details_url: str | None
    ) -> dict: ...
    async def update_check_run(self, owner: str, repo: str, check_run_id: int, **kw: Any) -> dict: ...
    async def submit_review(
        self, owner: str, repo: str, number: int, event: str, body: str, commit_id: str | None
    ) -> dict: ...


class DirectGitHub:
    def __init__(self, client: GitHubClient):
        self.c = client

    async def get_pr(self, owner, repo, number):
        return await asyncio.to_thread(self.c.get_pr, owner, repo, number)

    async def get_pr_files(self, owner, repo, number):
        return await asyncio.to_thread(self.c.get_pr_files, owner, repo, number)

    async def create_check_run(self, owner, repo, head_sha, name, details_url=None):
        return await asyncio.to_thread(self.c.create_check_run, owner, repo, head_sha, name, details_url)

    async def update_check_run(self, owner, repo, check_run_id, **kw):
        return await asyncio.to_thread(lambda: self.c.update_check_run(owner, repo, check_run_id, **kw))

    async def submit_review(self, owner, repo, number, event, body, commit_id=None):
        return await asyncio.to_thread(self.c.submit_review, owner, repo, number, event, body, commit_id)


class McpGitHub:
    """github-mcp over streamable HTTP (the server holds the GitHub credentials, not this process)."""

    def __init__(self, session, timeout: float, read_only: bool):
        self.session, self.timeout, self.read_only = session, timeout, read_only

    async def _call(self, tool: str, write: bool = False, **args) -> dict:
        if write and self.read_only:
            raise PermissionError(f"{tool}: this component has read-only GitHub access")
        res = await asyncio.wait_for(self.session.call_tool(tool, args), self.timeout)
        if getattr(res, "isError", False) or getattr(res, "is_error", False):
            raise RuntimeError(f"github-mcp.{tool}: {res.content[0].text if res.content else 'error'}")
        data = getattr(res, "structuredContent", None) or getattr(res, "structured_content", None)
        if data is None:
            data = json.loads(res.content[0].text)
        return data["result"] if isinstance(data, dict) and set(data) == {"result"} else data

    async def get_pr(self, owner, repo, number):
        return await self._call("get_pr", owner=owner, repo=repo, number=number)

    async def get_pr_files(self, owner, repo, number):
        return await self._call("get_pr_files", owner=owner, repo=repo, number=number)

    async def create_check_run(self, owner, repo, head_sha, name, details_url=None):
        args = {"owner": owner, "repo": repo, "head_sha": head_sha, "name": name, "details_url": details_url}
        return await self._call("create_check_run", True, **args)

    async def update_check_run(self, owner, repo, check_run_id, **kw):
        return await self._call(
            "update_check_run", True, owner=owner, repo=repo, check_run_id=check_run_id, **kw
        )

    async def submit_review(self, owner, repo, number, event, body, commit_id=None):
        return await self._call("submit_review", True, owner=owner, repo=repo, number=number, event=event,
                                body=body, commit_id=commit_id)  # fmt: skip


def direct_github(settings: Settings, *, read_only: bool) -> DirectGitHub:
    write = (lambda: None) if read_only else write_token_provider(settings)
    return DirectGitHub(GitHubClient(read_token_provider(settings), write, api_url=settings.github_api_url))


@contextlib.asynccontextmanager
async def open_github(settings: Settings, *, read_only: bool) -> AsyncIterator[GitHubPort]:
    if settings.use_mcp and settings.github_mcp_url:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        async with streamable_http_client(settings.github_mcp_url) as (read, write, *_):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield McpGitHub(session, settings.tool_timeout_seconds, read_only)
    else:
        yield direct_github(settings, read_only=read_only)
