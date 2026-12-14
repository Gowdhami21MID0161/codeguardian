"""Embeddings with the Azure OpenAI embedding deployment (keyless)."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from common.azure_clients import get_openai_client
from common.config import Settings, get_settings

Embedder = Callable[[Sequence[str]], list[list[float]]]
BATCH = 16


def make_embedder(settings: Settings | None = None) -> Embedder:
    s = settings or get_settings()
    client = get_openai_client(s)

    def embed(texts: Sequence[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), BATCH):
            resp = client.embeddings.create(model=s.embed_deployment, input=list(texts[i : i + BATCH]))
            out += [d.embedding for d in sorted(resp.data, key=lambda d: d.index)]
        bad = [len(v) for v in out if len(v) != s.embed_dimensions]
        if bad:
            raise RuntimeError(f"embedding size {bad[0]} != EMBED_DIMENSIONS {s.embed_dimensions}")
        return out

    return embed
