"""Phase 11A: the Report Validator's LLM judgement runs as a Foundry Agent Service prompt agent.

Only the judgement moves to Foundry. The mechanical checks (schema, counts, secrets, duplicates, real
locations) stay in code, and any Foundry failure still means "report not approved" (fail closed).

    agent definition  : model = CHAT_DEPLOYMENT, instructions = validator.SYSTEM (the 6B checklist),
                        temperature 0, JSON-schema output = Judgement, optional repo-mcp MCP tool
    invocation        : project OpenAI client -> responses.create(input, extra_body.agent_reference)
    drift guard       : the agent version's metadata carries sha256(SYSTEM); a mismatch is refused

azure-ai-projects 2.12.0 (Foundry projects v2 API). Deploy with infra/phase11_foundry_agent.py.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

from common.config import Settings
from common.logging import get_logger
from services.report_validator_agent.validator import SYSTEM, Judgement

log = get_logger("report_validator.foundry")
PROMPT_SHA = hashlib.sha256(SYSTEM.encode()).hexdigest()[:16]

JUDGEMENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "explanation_matches_code": {"type": "boolean"},
        "fix_appropriate": {"type": "boolean"},
        "wording_clear": {"type": "boolean"},
        "comment": {"type": "string", "description": "What is wrong, if anything, in one or two sentences"},
    },
    "required": ["explanation_matches_code", "fix_appropriate", "wording_clear", "comment"],
    "additionalProperties": False,
}


class FoundryAgentError(RuntimeError):
    pass


def agent_definition(settings: Settings):
    """PromptAgentDefinition for the hosted Report Validator (used by the deploy script)."""
    from azure.ai.projects.models import (
        MCPTool,
        PromptAgentDefinition,
        PromptAgentDefinitionTextOptions,
        TextResponseFormatJsonSchema,
    )

    tools = []
    if settings.repo_mcp_public_url:
        # Read-only repository tools, so the agent can look beyond the lines it was given.
        tools.append(
            MCPTool(
                server_label="repo_mcp",
                server_url=settings.repo_mcp_public_url,
                allowed_tools=["read_file", "search_code", "list_files"],
                require_approval="never",
            )
        )
    return PromptAgentDefinition(
        model=settings.chat_deployment,
        instructions=SYSTEM,
        temperature=0,
        tools=tools or None,
        text=PromptAgentDefinitionTextOptions(
            format=TextResponseFormatJsonSchema(name="judgement", schema=JUDGEMENT_SCHEMA, strict=True)
        ),
    )


class FoundryJudge:
    """`Judge[Judgement]` backed by the Foundry-hosted agent. `system` lives in the agent definition."""

    def __init__(self, settings: Settings, *, project: Any = None, openai_client: Any = None):
        if not settings.foundry_project_endpoint and project is None:
            raise FoundryAgentError("FOUNDRY_PROJECT_ENDPOINT is not configured")
        self.s = settings
        self.name = settings.foundry_report_validator_agent
        self.version = settings.foundry_agent_version
        self._project, self._openai = project, openai_client
        self._checked = False
        self._lock = asyncio.Lock()

    async def _clients(self):
        async with self._lock:
            if self._project is None:
                from azure.ai.projects.aio import AIProjectClient

                from common.azure_clients import get_async_credential

                self._project = AIProjectClient(
                    endpoint=self.s.foundry_project_endpoint, credential=get_async_credential()
                )
            if self._openai is None:
                self._openai = self._project.get_openai_client()
            if not self._checked:
                await self._check_version()
                self._checked = True
        return self._openai

    async def _check_version(self) -> None:
        """Refuse an agent whose instructions are not the checklist this code was reviewed with."""
        if self.version:
            chosen = await self._project.agents.get_version(self.name, str(self.version))
        else:
            details = await self._project.agents.get(self.name)
            versions = getattr(details, "versions", None)
            chosen = getattr(versions, "latest", None)
            if chosen is not None:
                self.version = getattr(chosen, "version", None)  # pin it: a later redeploy can't swap mid-run
        meta = dict(getattr(chosen, "metadata", None) or {}) if chosen is not None else {}
        if meta.get("prompt_sha") != PROMPT_SHA:
            raise FoundryAgentError(
                f"Foundry agent {self.name!r} instructions differ from this build "
                f"(prompt_sha {meta.get('prompt_sha')!r} != {PROMPT_SHA!r}); redeploy it"
            )

    async def ask(self, system: str, user: str) -> Judgement:
        if system != SYSTEM:
            raise FoundryAgentError("FoundryJudge only serves the Report Validator checklist")
        client = await self._clients()
        ref = {"type": "agent_reference", "name": self.name}
        if self.version:
            ref["version"] = str(self.version)
        response = await asyncio.wait_for(
            client.responses.create(input=user, extra_body={"agent_reference": ref}),
            self.s.llm_timeout_seconds,
        )
        text = getattr(response, "output_text", None) or ""
        try:
            return Judgement.model_validate(json.loads(text))
        except (ValueError, TypeError) as e:  # not JSON / wrong shape -> validator_error -> not approved
            raise FoundryAgentError(f"Foundry agent returned an invalid judgement: {text[:200]!r}") from e

    async def aclose(self) -> None:
        for c in (self._openai, self._project):
            close = getattr(c, "close", None)
            if close is not None:
                res = close()
                if asyncio.iscoroutine(res):
                    await res
