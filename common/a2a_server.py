"""Host one CodeGuardian agent as an A2A service (a2a-sdk 1.4 on FastAPI, JSON-RPC binding).

    GET  /.well-known/agent-card.json   agent card: name, description, skills, endpoint, auth scheme
    POST /a2a                           JSON-RPC message/send - requires a token minted for this agent
    GET  /health

Requests carry X-Correlation-Id (= scan_id); every log line of the skill carries it as scan_id.
A skill never crashes the service: failures become {"ok": false, "error": ...} replies.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from a2a.helpers import get_raw_parts, new_raw_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import a2a_pb2 as pb
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common.a2a_auth import AuthError, verify
from common.config import Settings
from common.logging import get_logger, mask_secrets, scan_context

JSON = "application/json"
RPC_PATH = "/a2a"
MAX_BODY_BYTES = 32 * 1024 * 1024
ALLOWED_CALLERS = {"orchestrator"}  # rule 9: only the Orchestrator may call internal agents

Handler = Callable[[dict], Awaitable[dict]]


def build_card(info, public_url: str) -> pb.AgentCard:
    return pb.AgentCard(
        name=info.name,
        description=info.description,
        version="0.9.0",
        provider=pb.AgentProvider(organization="CodeGuardian AI", url="https://github.com/"),
        supported_interfaces=[
            pb.AgentInterface(
                url=f"{public_url.rstrip('/')}{RPC_PATH}", protocol_binding="JSONRPC", protocol_version="1.0"
            )
        ],
        capabilities=pb.AgentCapabilities(streaming=False, push_notifications=False),
        security_schemes={
            "orchestratorToken": pb.SecurityScheme(
                http_auth_security_scheme=pb.HTTPAuthSecurityScheme(
                    scheme="bearer",
                    bearer_format="CodeGuardian HMAC",
                    description="Short-lived token minted by the Orchestrator for this agent (aud = name).",
                )
            )
        },
        security_requirements=[pb.SecurityRequirement(schemes={"orchestratorToken": pb.StringList()})],
        default_input_modes=[JSON],
        default_output_modes=[JSON],
        skills=[
            pb.AgentSkill(id=s.id, name=s.name, description=s.description, tags=list(s.tags) or [info.name])
            for s in info.skills
        ],
    )


class SkillExecutor(AgentExecutor):
    def __init__(self, info, handlers: dict[str, Handler], timeout: float):
        self.info, self.handlers, self.timeout = info, handlers, timeout
        self.log = get_logger(f"agent.{info.name}")

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        headers = (context.call_context.state.get("headers") or {}) if context.call_context else {}
        cid = headers.get("x-correlation-id")
        with scan_context(cid):
            reply = await self._run(context)
        await event_queue.enqueue_event(
            new_raw_message(
                json.dumps(reply).encode(),
                media_type=JSON,
                context_id=context.context_id,
                role=pb.Role.ROLE_AGENT,
            )
        )

    async def _run(self, context: RequestContext) -> dict:
        t0, skill = time.perf_counter(), "?"
        try:
            raws = get_raw_parts(context.message.parts) if context.message else []
            if not raws:
                raise ValueError("request has no application/json part")
            request = json.loads(raws[0])
            skill = str(request.get("skill"))
            handler = self.handlers.get(skill)
            if handler is None:
                raise ValueError(f"unknown skill {skill!r}")
            payload = request.get("input")
            if not isinstance(payload, dict):
                raise ValueError("input must be a JSON object")
            output = await asyncio.wait_for(handler(payload), self.timeout)
            reply = {"ok": True, "output": json.loads(json.dumps(output))}
        except Exception as e:
            self.log.exception("skill failed", extra={"skill": skill})
            reply = {"ok": False, "error": mask_secrets(f"{type(e).__name__}: {e}")[:500]}
        ms = round((time.perf_counter() - t0) * 1000)
        self.log.info(
            "a2a request", extra={"agent": self.info.name, "skill": skill, "ms": ms, "ok": reply["ok"]}
        )
        return reply

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError("skills are not cancellable")


def create_agent_app(
    info,
    settings: Settings,
    open_handlers: Callable[[Settings], AsyncIterator[dict[str, Handler]]],
    public_url: str,
) -> FastAPI:
    """`open_handlers(settings)` is an async context manager yielding {skill_id: handler}."""
    log = get_logger(f"agent.{info.name}")
    card = build_card(info, public_url)
    handlers: dict[str, Handler] = {}
    secret = settings.a2a_auth_secret.get_secret_value() if settings.a2a_auth_secret else ""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not secret:
            raise RuntimeError(
                "A2A_AUTH_SECRET is not configured: refusing to serve unauthenticated agent calls"
            )
        async with open_handlers(settings) as h:
            handlers.update(h)
            log.info("agent ready", extra={"agent": info.name, "skills": sorted(h)})
            yield

    app = FastAPI(title=info.title, version="0.9.0", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        if request.url.path != RPC_PATH:
            return await call_next(request)
        if int(request.headers.get("content-length") or 0) > MAX_BODY_BYTES:
            return JSONResponse({"error": "request too large"}, status_code=413)
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return JSONResponse({"error": "missing bearer token"}, status_code=401)
        try:
            claims = verify(auth[7:].strip(), secret, audience=info.name, allowed_issuers=ALLOWED_CALLERS)
        except AuthError as e:
            log.warning(
                "a2a call rejected",
                extra={"reason": str(e), "client": request.client and request.client.host},
            )
            return JSONResponse({"error": f"unauthorized: {e}"}, status_code=401)
        if claims.get("cid") != request.headers.get("x-correlation-id"):
            return JSONResponse({"error": "correlation id does not match token"}, status_code=401)
        return await call_next(request)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "agent": info.name, "ready": bool(handlers)}

    request_handler = DefaultRequestHandlerV2(
        agent_executor=SkillExecutor(info, handlers, settings.a2a_timeout_seconds),
        task_store=InMemoryTaskStore(),
        agent_card=card,
    )
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=create_jsonrpc_routes(request_handler, RPC_PATH),
    )
    return app
