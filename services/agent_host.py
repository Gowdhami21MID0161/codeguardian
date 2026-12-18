"""Build the A2A service for one agent: `create_service("scanner")` -> FastAPI app.

Each agent opens its own toolbox (repo-mcp / analysis-mcp over MCP when USE_MCP=true) and has no
database access; only the Orchestrator talks to Cosmos DB and to the outside world.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI

from common.a2a_server import create_agent_app
from common.config import Settings, get_settings
from common.telemetry import instrument_app
from common.telemetry import setup as setup_telemetry
from services.agents import REGISTRY, agent_url
from services.runtime import AgentRuntime
from services.scanner_agent.toolbox import open_toolbox


def create_service(
    agent: str, settings: Settings | None = None, runtime: AgentRuntime | None = None
) -> FastAPI:
    """`runtime` lets tests inject fakes; otherwise one is built from settings at startup."""
    settings = settings or get_settings()
    setup_telemetry(f"{agent}-agent")
    module = REGISTRY[agent]
    info = module.AGENT

    @asynccontextmanager
    async def open_handlers(s: Settings):
        if runtime is not None:
            yield module.handlers(runtime)
            return
        if info.needs_toolbox and s.use_llm:
            await asyncio.to_thread(_warm_up)
        if not info.needs_toolbox:
            if info.needs_github:
                from services.pr_gate_agent.github import open_github

                async with open_github(s, read_only=False) as gh:
                    yield module.handlers(AgentRuntime(settings=s, github=gh, use_llm=s.use_llm))
            else:
                yield module.handlers(AgentRuntime(settings=s, use_llm=s.use_llm))
            return
        async with open_toolbox(s, use_mcp=s.use_mcp) as tb:
            yield module.handlers(AgentRuntime(settings=s, toolbox=tb, use_llm=s.use_llm))

    app = create_agent_app(info, settings, open_handlers, public_url=agent_url(settings, agent))
    instrument_app(app)
    return app


def _warm_up() -> None:
    import langchain_openai  # noqa: F401

    from services.scanner_agent.agent import known_cwes

    known_cwes()
