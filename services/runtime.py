"""What an agent needs to run its skills: settings, its MCP toolbox, and the LLM-backed components.

The same runtime backs both transports: in-process (dev, tests) and an A2A service (one per agent).
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from common.config import Settings
from services.report_agent.report import ReportGenerator
from services.report_validator_agent.validator import ReportValidator
from services.scanner_agent.agent import FileReviewer
from services.scanner_agent.toolbox import Toolbox, read_lines

Handler = Callable[[dict], Awaitable[dict]]
MAX_CACHED_WORKSPACES = 4


@dataclass(frozen=True)
class SkillInfo:
    id: str
    name: str
    description: str
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentInfo:
    """Published in the agent card. `name` is also the token audience and the routing key."""

    name: str
    title: str
    description: str
    skills: tuple[SkillInfo, ...]
    needs_toolbox: bool = True
    needs_github: bool = False  # write-scoped GitHub access (check runs, reviews)


@dataclass
class AgentRuntime:
    settings: Settings
    toolbox: Toolbox | None = None
    use_llm: bool = True
    reviewer: FileReviewer | None = None  # None -> LangChain/Azure OpenAI reviewer
    validator_judge: Any = None
    report_generator: ReportGenerator | None = None
    report_validator: ReportValidator | None = None
    github: Any = None  # GitHubPort with write scope: PR Gate only
    _lines: OrderedDict = field(default_factory=OrderedDict)

    def __post_init__(self):
        self.report_generator = self.report_generator or ReportGenerator(use_llm=self.use_llm)
        if self.report_validator is None:
            judge = None
            if self.use_llm and self.settings.report_validator_backend == "foundry":
                from services.report_validator_agent.foundry import FoundryJudge

                judge = FoundryJudge(self.settings)  # Phase 11A: judgement by the Foundry-hosted agent
            elif self.settings.report_validator_backend not in ("local", "foundry"):
                raise ValueError("REPORT_VALIDATOR_BACKEND must be local or foundry")
            self.report_validator = ReportValidator(self.settings, judge=judge, use_llm=self.use_llm)

    def lines_of(self, workspace: str) -> Callable[[str], Awaitable[list[str] | None]]:
        """File lines of a workspace, read once through the toolbox (bounded cache: last few scans)."""
        cache = self._lines.setdefault(workspace, {})
        self._lines.move_to_end(workspace)
        while len(self._lines) > MAX_CACHED_WORKSPACES:
            self._lines.popitem(last=False)

        async def f(path: str) -> list[str] | None:
            if path not in cache:
                try:
                    cache[path] = await read_lines(self.toolbox, workspace, path)
                except Exception:
                    cache[path] = None
            return cache[path]

        return f

    def forget(self, workspace: str) -> None:
        self._lines.pop(workspace, None)
