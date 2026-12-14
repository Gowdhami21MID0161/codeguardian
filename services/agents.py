"""How the Orchestrator reaches the agents: `await agents.call(agent, skill, payload) -> dict`.

LocalAgents  - in-process (dev, tests); payloads still go through a JSON round trip, as on the wire.
A2AAgents    - one A2A service per agent (Phase 9): signed token, correlation id header, timeout,
               one retry on transport failure, then AgentUnavailable (the graph fails closed).

Every call is recorded as a hop {agent, skill, correlation_id, ms, ok, attempts, transport} in the
node's hop list (state["hops"]) and logged, so one scan's path through all agents can be traced.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Protocol

from common.config import Settings
from common.logging import current_scan_id, get_logger
from services.pr_gate_agent import skills as pr_gate
from services.report_agent import skills as report
from services.report_validator_agent import skills as report_validator
from services.runtime import AgentInfo, AgentRuntime, Handler
from services.scanner_agent import skills as scanner
from services.validator_agent import skills as validator

log = get_logger("a2a")

REGISTRY = {m.AGENT.name: m for m in (scanner, validator, report, report_validator, pr_gate)}
_hops: contextvars.ContextVar[list[dict] | None] = contextvars.ContextVar("hops", default=None)


class AgentError(Exception):
    """The agent answered, but the skill failed (bad input, analyser failure, ...). Not retried."""


class AgentUnavailable(AgentError):
    """The agent could not be reached or timed out, after one retry."""


class Agents(Protocol):
    async def call(self, agent: str, skill: str, payload: dict) -> dict: ...

    async def aclose(self) -> None: ...


@contextmanager
def recording_hops() -> Iterator[list[dict]]:
    hops: list[dict] = []
    token = _hops.set(hops)
    try:
        yield hops
    finally:
        _hops.reset(token)


def _record(
    agent: str, skill: str, transport: str, t0: float, ok: bool, attempts: int, error: str = ""
) -> None:
    hop = {
        "agent": agent,
        "skill": skill,
        "correlation_id": current_scan_id(),
        "transport": transport,
        "ms": round((time.perf_counter() - t0) * 1000),
        "ok": ok,
        "attempts": attempts,
    }
    if error:
        hop["error"] = error[:200]
    if (hops := _hops.get()) is not None:
        hops.append(hop)
    log.info("a2a hop", extra={k: v for k, v in hop.items() if k != "correlation_id"})


def agent_url(settings: Settings, agent: str) -> str:
    return {
        "scanner": settings.scanner_agent_url,
        "validator": settings.validator_agent_url,
        "report": settings.report_agent_url,
        "report-validator": settings.report_validator_agent_url,
        "pr-gate": settings.pr_gate_agent_url,
    }[agent].rstrip("/")


def info(agent: str) -> AgentInfo:
    return REGISTRY[agent].AGENT


class LocalAgents:
    def __init__(self, runtime: AgentRuntime):
        self.handlers: dict[str, dict[str, Handler]] = {n: m.handlers(runtime) for n, m in REGISTRY.items()}

    async def call(self, agent: str, skill: str, payload: dict) -> dict:
        handler = self.handlers.get(agent, {}).get(skill)
        if handler is None:
            raise AgentError(f"{agent} has no skill {skill!r}")
        t0 = time.perf_counter()
        try:
            out = await handler(json.loads(json.dumps(payload)))
            out = json.loads(json.dumps(out))
        except Exception as e:
            _record(agent, skill, "local", t0, False, 1, f"{type(e).__name__}: {e}")
            raise AgentError(f"{agent}.{skill}: {type(e).__name__}: {e}") from e
        _record(agent, skill, "local", t0, True, 1)
        return out

    async def aclose(self) -> None:
        return None


class A2AAgents:
    def __init__(self, settings: Settings):
        from common.a2a_client import AgentClient

        self.clients = {name: AgentClient(settings, name, agent_url(settings, name)) for name in REGISTRY}

    async def call(self, agent: str, skill: str, payload: dict) -> dict:
        from common.a2a_client import RemoteSkillError, TransportFailure

        t0 = time.perf_counter()
        client = self.clients[agent]
        try:
            out, attempts = await client.call(skill, payload)
        except TransportFailure as e:
            _record(agent, skill, "a2a", t0, False, e.attempts, str(e))
            raise AgentUnavailable(
                f"{agent}.{skill}: agent unavailable after {e.attempts} attempt(s): {e}"
            ) from e
        except RemoteSkillError as e:
            _record(agent, skill, "a2a", t0, False, 1, str(e))
            raise AgentError(f"{agent}.{skill}: {e}") from e
        _record(agent, skill, "a2a", t0, True, attempts)
        return out

    async def aclose(self) -> None:
        await asyncio.gather(*(c.aclose() for c in self.clients.values()), return_exceptions=True)
