"""Semantic memory (spec 4.5): embeddings of confirmed findings and their fixes, kept in an Azure AI
Search index separate from the knowledge base, for similarity lookup ("have we seen this before, where,
and how was it fixed?").

Only validated findings from approved reports are remembered, one document per (repository, finding
fingerprint), so re-scans update rather than duplicate. Lookups are advisory context for people and
agents; they never change a finding, a severity or the gate decision. Writes are best effort: a failure
is logged and the scan result is unaffected.

Backends: `memory` (tests / offline: token overlap) and `search` (Azure AI Search, hybrid keyword +
vector with the embedding deployment). SEMANTIC_MEMORY=off disables it.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Protocol

from common.config import Settings
from common.fingerprint import fingerprint
from common.logging import mask_secrets
from common.models import Finding

MAX_TEXT = 4000


def doc_id(repo: str, f: Finding) -> str:
    return hashlib.sha256(f"{repo}|{fingerprint(f)}".encode()).hexdigest()[:40]


def finding_text(f: Finding) -> str:
    """What is embedded: the kind of problem and its fix, plus the (masked) code."""
    parts = [
        f.title,
        f.cwe or "",
        f.category.value,
        f.explanation,
        f"Fix: {f.suggested_fix}",
        mask_secrets(f.evidence),
    ]
    return "\n".join(p for p in parts if p)[:MAX_TEXT]


def to_doc(repo: str, scan_id: str, f: Finding) -> dict:
    return {
        "id": doc_id(repo, f),
        "repo": repo,
        "scan_id": scan_id,
        "title": f.title,
        "category": f.category.value,
        "severity": f.severity.value,
        "cwe": f.cwe or "",
        "file_path": f.file_path,
        "start_line": f.start_line,
        "suggested_fix": f.suggested_fix,
        "content": finding_text(f),
        "seen_at": datetime.now(UTC).isoformat(),
    }


class SemanticMemory(Protocol):
    def remember(self, repo: str, scan_id: str, findings: list[Finding]) -> int: ...
    def similar(self, text: str, k: int = 5, repo: str | None = None) -> list[dict]: ...


_WORD = re.compile(r"[A-Za-z0-9_]{3,}")


def _words(t: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(t)}


class InMemorySemantic:
    """Offline backend: Jaccard overlap of words. Same contract as the Search backend."""

    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}

    def remember(self, repo: str, scan_id: str, findings: list[Finding]) -> int:
        for f in findings:
            d = to_doc(repo, scan_id, f)
            self.docs[d["id"]] = d
        return len(findings)

    def similar(self, text: str, k: int = 5, repo: str | None = None) -> list[dict]:
        q = _words(text)
        scored = []
        for d in self.docs.values():
            if repo and d["repo"] != repo:
                continue
            w = _words(d["content"])
            score = len(q & w) / (len(q | w) or 1)
            if score > 0:
                scored.append({**d, "score": round(score, 3)})
        return sorted(scored, key=lambda d: -d["score"])[:k]


class SearchSemantic:
    """Azure AI Search index (default `finding-memory`), created on first use."""

    def __init__(self, s: Settings):
        from azure.search.documents import SearchClient
        from azure.search.documents.indexes import SearchIndexClient

        from common.azure_clients import search_credential
        from rag.embeddings import make_embedder

        if not s.search_endpoint:
            raise RuntimeError("SEARCH_ENDPOINT is not configured")
        self.s = s
        self.index = s.semantic_memory_index
        self.embed = make_embedder(s)
        cred = search_credential()
        self._admin = SearchIndexClient(s.search_endpoint, cred)
        self.client = SearchClient(s.search_endpoint, self.index, cred)
        self._ready = False

    def _ensure_index(self) -> None:
        if self._ready:
            return
        from azure.search.documents.indexes.models import (
            HnswAlgorithmConfiguration,
            SearchableField,
            SearchField,
            SearchFieldDataType,
            SearchIndex,
            SimpleField,
            VectorSearch,
            VectorSearchProfile,
        )

        names = set(self._admin.list_index_names())
        if self.index not in names:
            st = SearchFieldDataType.String
            fields = [
                SimpleField(name="id", type=st, key=True),
                SimpleField(name="repo", type=st, filterable=True, facetable=True),
                SimpleField(name="scan_id", type=st),
                SearchableField(name="title", type=st),
                SimpleField(name="category", type=st, filterable=True),
                SimpleField(name="severity", type=st, filterable=True),
                SimpleField(name="cwe", type=st, filterable=True),
                SimpleField(name="file_path", type=st),
                SimpleField(name="start_line", type=SearchFieldDataType.Int32),
                SimpleField(name="suggested_fix", type=st),
                SearchableField(name="content", type=st, analyzer_name="en.microsoft"),
                SimpleField(name="seen_at", type=st, sortable=True),
                SearchField(
                    name="content_vector",
                    type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True,
                    vector_search_dimensions=self.s.embed_dimensions,
                    vector_search_profile_name="fm-profile",
                ),
            ]
            vs = VectorSearch(
                algorithms=[HnswAlgorithmConfiguration(name="fm-hnsw")],
                profiles=[VectorSearchProfile(name="fm-profile", algorithm_configuration_name="fm-hnsw")],
            )
            self._admin.create_index(SearchIndex(name=self.index, fields=fields, vector_search=vs))
        self._ready = True

    def remember(self, repo: str, scan_id: str, findings: list[Finding]) -> int:
        if not findings:
            return 0
        self._ensure_index()
        docs = [to_doc(repo, scan_id, f) for f in findings]
        vectors = self.embed([d["content"] for d in docs])
        for d, v in zip(docs, vectors, strict=True):
            d["content_vector"] = v
        self.client.merge_or_upload_documents(docs)
        return len(docs)

    def similar(self, text: str, k: int = 5, repo: str | None = None) -> list[dict]:
        from azure.search.documents.models import VectorizedQuery

        self._ensure_index()
        vec = self.embed([text[:MAX_TEXT]])[0]
        flt = None
        if repo:
            flt = "repo eq '" + repo.replace("'", "''") + "'"
        hits = self.client.search(
            search_text=text[:1000],
            vector_queries=[VectorizedQuery(vector=vec, k_nearest_neighbors=k, fields="content_vector")],
            filter=flt,
            top=k,
            select=["id", "repo", "scan_id", "title", "category", "severity", "cwe", "file_path",
                    "start_line", "suggested_fix", "seen_at"],
        )  # fmt: skip
        return [
            {**{x: h.get(x) for x in h if not x.startswith("@")}, "score": h.get("@search.score")}
            for h in hits
        ]


class Disabled:
    def remember(self, repo: str, scan_id: str, findings: list[Finding]) -> int:
        return 0

    def similar(self, text: str, k: int = 5, repo: str | None = None) -> list[dict]:
        return []


def make_semantic(s: Settings) -> SemanticMemory:
    if s.semantic_memory == "search":
        return SearchSemantic(s)
    if s.semantic_memory == "memory":
        return InMemorySemantic()
    return Disabled()
