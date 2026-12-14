"""Hybrid (keyword + vector) retrieval over the security knowledge index, with citations.

from rag.retrieve import retrieve
for p in retrieve("How should SQL queries be built safely in Python?", language="python"):
    print(p.citation, p.score)
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

from common.config import Settings, get_settings
from rag.embeddings import Embedder

SELECT = [
    "id",
    "content",
    "title",
    "source",
    "url",
    "topic",
    "language",
    "cwe_id",
    "owasp_id",
    "rule_id",
    "mandatory",
]
MAX_K = 10
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9:._ -]{1,60}$")


class Passage(BaseModel):
    id: str
    content: str
    title: str
    source: str
    url: str
    topic: str
    language: str
    cwe_id: list[str] = []
    owasp_id: str | None = None
    rule_id: str | None = None
    mandatory: bool = False
    score: float = 0.0

    @property
    def citation(self) -> str:
        return f"{self.title} — {self.source} ({self.url})"


def _q(value: str) -> str:
    """OData string literal; values are validated first so a query cannot inject filter syntax."""
    if not _SAFE_VALUE.match(value):
        raise ValueError(f"invalid filter value: {value!r}")
    return "'" + value.replace("'", "''") + "'"


def build_filter(
    language: str | None = None, cwe_id: str | None = None, topic: str | None = None
) -> str | None:
    parts = []
    if language:
        # language-specific guidance plus language-neutral material (OWASP, CWE)
        parts.append(f"(language eq {_q(language.lower())} or language eq 'any')")
    if cwe_id:
        parts.append(f"cwe_id/any(c: c eq {_q(cwe_id.upper())})")
    if topic:
        parts.append(f"topic eq {_q(topic)}")
    return " and ".join(parts) or None


def retrieve(
    query: str,
    language: str | None = None,
    k: int | None = None,
    *,
    cwe_id: str | None = None,
    topic: str | None = None,
    use_vector: bool = True,
    search_client: Any = None,
    embed: Embedder | None = None,
    settings: Settings | None = None,
) -> list[Passage]:
    """Top-k passages for a question. Hybrid search: BM25 keyword + vector, fused by Azure AI Search (RRF)."""
    from azure.search.documents.models import VectorizedQuery

    s = settings or get_settings()
    query = query.strip()[:1000]
    if not query:
        raise ValueError("query is empty")
    k = max(1, min(k or s.rag_top_k, MAX_K))
    client = search_client or _search_client(s)

    vector_queries = None
    if use_vector:
        embedder = embed or _embedder(s)
        vector = embedder([query])[0]
        vector_queries = [
            VectorizedQuery(vector=vector, k_nearest_neighbors=max(k * 3, 10), fields="content_vector")
        ]

    results = client.search(
        search_text=query,
        vector_queries=vector_queries,
        filter=build_filter(language, cwe_id, topic),
        select=SELECT,
        top=k,
    )
    passages = []
    for r in results:
        fields = {f: r.get(f) for f in SELECT if r.get(f) is not None}
        passages.append(Passage(**fields, score=r.get("@search.score", 0.0)))
    return passages[:k]


def format_passages(passages: list[Passage]) -> str:
    """Render passages for an LLM prompt with numbered citations."""
    if not passages:
        return "No relevant guidance found in the knowledge base."
    blocks = []
    for i, p in enumerate(passages, 1):
        refs = ", ".join(filter(None, [*p.cwe_id, p.owasp_id, p.rule_id]))
        blocks.append(f"[{i}] {p.citation}" + (f"  refs: {refs}" if refs else "") + f"\n{p.content}")
    return "\n\n".join(blocks)


# ------------------------------------------------------------------ lazily created clients
_clients: dict[str, Any] = {}


def _search_client(s: Settings):
    from azure.search.documents import SearchClient

    from common.azure_clients import search_credential

    if not s.search_endpoint:
        raise RuntimeError("SEARCH_ENDPOINT is not configured (infra/phase1-outputs.env)")
    key = f"search:{s.search_endpoint}:{s.search_index}"
    if key not in _clients:
        _clients[key] = SearchClient(s.search_endpoint, s.search_index, search_credential())
    return _clients[key]


def _embedder(s: Settings) -> Embedder:
    from rag.embeddings import make_embedder

    key = f"embed:{s.aoai_endpoint}:{s.embed_deployment}"
    if key not in _clients:
        _clients[key] = make_embedder(s)
    return _clients[key]
