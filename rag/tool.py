"""LangChain tool `security_knowledge_search` used by the Scanner and Validator agents (Phase 5+)."""

from __future__ import annotations

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from rag.retrieve import format_passages, retrieve


class KnowledgeQuery(BaseModel):
    query: str = Field(description="Question or weakness description, e.g. 'safe SQL queries in Python'")
    language: str | None = Field(
        default=None, description="Programming language filter: python or javascript"
    )
    cwe_id: str | None = Field(default=None, description="Restrict to one weakness, e.g. CWE-89")


@tool("security_knowledge_search", args_schema=KnowledgeQuery, response_format="content_and_artifact")
def security_knowledge_search(query: str, language: str | None = None, cwe_id: str | None = None):
    """Search the security knowledge base (OWASP Top 10, CWE, secure coding guides, organisation coding
    standards, remediation patterns). Returns numbered passages with source citations. Use it to confirm
    the CWE/OWASP id of a finding and to ground the explanation and suggested fix. Cite only ids and
    sources that appear in the returned passages."""
    passages = retrieve(query, language=language, cwe_id=cwe_id)
    return format_passages(passages), [p.model_dump() for p in passages]
