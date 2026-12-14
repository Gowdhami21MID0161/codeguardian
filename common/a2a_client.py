"""A2A client used by the Orchestrator (a2a-sdk 1.4, JSON-RPC binding, non-streaming).

Wire format, both ways: one raw part, media type application/json.
    request  {"skill": "<id>", "input": {...}}
    reply    {"ok": true, "output": {...}} | {"ok": false, "error": "..."}
(Raw JSON instead of a structured data part: protobuf Struct turns every int into a float.)

Each HTTP request carries a fresh signed token (audience = the agent) and X-Correlation-Id = scan_id.
Timeouts / connection errors are retried once; then TransportFailure (the caller fails closed).
"""

from __future__ import annotations

import asyncio
import json

import httpx
from a2a.client import A2AClientError, ClientConfig, create_client
from a2a.helpers import get_raw_parts, new_raw_message
from a2a.types import a2a_pb2 as pb

from common.a2a_auth import mint
from common.config import Settings
from common.logging import current_scan_id, get_logger

log = get_logger("a2a.client")
JSON = "application/json"
CARD_PATH = "/.well-known/agent-card.json"
RPC_PATH = "/a2a"
RETRY_DELAY_SECONDS = 1.0


class TransportFailure(Exception):
    def __init__(self, message: str, attempts: int):
        super().__init__(message)
        self.attempts = attempts


class RemoteSkillError(Exception):
    pass


class _TokenAuth(httpx.Auth):
    def __init__(self, settings: Settings, audience: str):
        if settings.a2a_auth_secret is None:
            raise RuntimeError("A2A_AUTH_SECRET is required when AGENT_TRANSPORT=a2a")
        self.secret = settings.a2a_auth_secret.get_secret_value()
        self.issuer, self.audience, self.ttl = settings.agent_name, audience, settings.a2a_token_ttl_seconds

    def auth_flow(self, request: httpx.Request):
        cid = current_scan_id()
        token = mint(
            self.secret, issuer=self.issuer, audience=self.audience, correlation_id=cid, ttl=self.ttl
        )
        request.headers["Authorization"] = f"Bearer {token}"
        if cid:
            request.headers["X-Correlation-Id"] = cid
        yield request


class AgentClient:
    def __init__(self, settings: Settings, agent: str, url: str, http: httpx.AsyncClient | None = None):
        self.agent, self.url = agent, url.rstrip("/")
        self.timeout = settings.a2a_timeout_seconds
        self.http = http or httpx.AsyncClient(
            base_url=self.url,
            timeout=httpx.Timeout(self.timeout, connect=5.0),
        )
        self.http.auth = _TokenAuth(settings, agent)
        self._client = None
        self._skills: set[str] | None = None
        self._lock = asyncio.Lock()

    async def _connect(self):
        """Discover the agent card once: the agent must be who we expect and offer the skills we call."""
        async with self._lock:
            if self._client is None:
                r = await self.http.get(f"{self.url}{CARD_PATH}")
                r.raise_for_status()
                card = r.json()
                if card.get("name") != self.agent:
                    raise RemoteSkillError(
                        f"agent card at {self.url} is {card.get('name')!r}, expected {self.agent!r}"
                    )
                self._skills = {s.get("id") for s in card.get("skills") or []}
                self._client = await create_client(
                    _card(self.agent, f"{self.url}{RPC_PATH}"),
                    ClientConfig(streaming=False, httpx_client=self.http),
                )
        return self._client

    async def _send(self, skill: str, payload: dict) -> dict:
        client = await self._connect()
        if skill not in (self._skills or set()):
            raise RemoteSkillError(f"{self.agent} does not offer skill {skill!r}")
        body = json.dumps({"skill": skill, "input": payload}).encode()
        request = pb.SendMessageRequest(
            message=new_raw_message(body, media_type=JSON, role=pb.Role.ROLE_USER)
        )
        async for event in client.send_message(request):
            if event.HasField("message"):
                return _reply(event.message.parts)
            if event.HasField("task"):
                task = event.task
                if task.status.HasField("message"):
                    return _reply(task.status.message.parts)
                raise RemoteSkillError(f"task ended without a reply (state {task.status.state})")
        raise RemoteSkillError("no reply")

    async def call(self, skill: str, payload: dict) -> tuple[dict, int]:
        """Returns (output, attempts). Raises TransportFailure or RemoteSkillError."""
        for attempt in (1, 2):
            try:
                reply = await asyncio.wait_for(self._send(skill, payload), self.timeout + 5)
            except (A2AClientError, httpx.HTTPError, TimeoutError, OSError) as e:
                msg = f"{type(e).__name__}: {e}"[:300] or type(e).__name__
                if attempt == 2:
                    raise TransportFailure(msg, attempt) from e
                log.warning(
                    "a2a call failed, retrying once",
                    extra={"agent": self.agent, "skill": skill, "error": msg},
                )
                self._client = None  # re-discover: the agent may have restarted elsewhere
                await asyncio.sleep(RETRY_DELAY_SECONDS)
                continue
            if not reply.get("ok"):
                raise RemoteSkillError(str(reply.get("error") or "skill failed")[:500])
            return reply.get("output") or {}, attempt
        raise AssertionError("unreachable")

    async def aclose(self) -> None:
        await self.http.aclose()


def _card(name: str, rpc_url: str) -> pb.AgentCard:
    """Card used to send: the URL is the one we configured, never one taken from the remote card."""
    return pb.AgentCard(
        name=name,
        version="1",
        supported_interfaces=[
            pb.AgentInterface(url=rpc_url, protocol_binding="JSONRPC", protocol_version="1.0")
        ],
        capabilities=pb.AgentCapabilities(streaming=False),
        default_input_modes=[JSON],
        default_output_modes=[JSON],
    )


def _reply(parts) -> dict:
    raws = get_raw_parts(parts)
    if not raws:
        raise RemoteSkillError("reply has no JSON part")
    try:
        data = json.loads(raws[0])
    except ValueError as e:
        raise RemoteSkillError("reply is not JSON") from e
    if not isinstance(data, dict):
        raise RemoteSkillError("reply is not a JSON object")
    return data
