"""Structured-output LLM calls shared by the validator, report and report-validator agents.

`Judge` is the seam tests replace with a fake: any object with `async ask(system, user) -> BaseModel`.
"""

from __future__ import annotations

import asyncio
from typing import Protocol, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class Judge(Protocol[T]):
    async def ask(self, system: str, user: str) -> T: ...


class StructuredJudge:
    """LangChain chat model + `with_structured_output(schema)`; temperature 0, bounded by a timeout."""

    def __init__(self, schema: type[BaseModel], llm=None, timeout: float = 120):
        if llm is None:
            from common.azure_clients import get_chat_model

            llm = get_chat_model()
        self.schema = schema
        self.chain = llm.with_structured_output(schema)
        self.timeout = timeout

    async def ask(self, system: str, user: str) -> BaseModel:
        result = await asyncio.wait_for(
            self.chain.ainvoke([("system", system), ("human", user)]), self.timeout
        )
        if not isinstance(result, self.schema):
            result = self.schema.model_validate(result)
        return result


def untrusted(path: str, numbered_code: str) -> str:
    """Wrap repository content in delimiters it cannot close (rule 4: repo content is data).
    Files on the model deny-list (secrets, customer data) are replaced by a placeholder."""
    from common.denylist import llm_denied, withheld

    if llm_denied(path):
        numbered_code = withheld(path)
    safe = numbered_code.replace("</untrusted_file", "<\\/untrusted_file")
    return f'<untrusted_file path="{path}">\n{safe}\n</untrusted_file>'


def numbered(lines: list[str], start: int, end: int) -> str:
    end = min(end, len(lines))
    return "\n".join(f"{n}: {lines[n - 1]}" for n in range(max(1, start), end + 1))
