"""Build the security knowledge index: chunk rag/data, embed, create the index, upload in batches.

    .\\.venv\\Scripts\\python.exe -m rag.ingest --dry-run     # offline: show chunks and token sizes
    .\\.venv\\Scripts\\python.exe -m rag.ingest               # create/update index and upload
    .\\.venv\\Scripts\\python.exe -m rag.ingest --recreate    # drop and rebuild the index

Needs: az login, SEARCH_ENDPOINT, AOAI_ENDPOINT, and the roles Search Service Contributor +
Search Index Data Contributor on the search service (RBAC enabled on the service).
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from common.config import get_settings
from common.logging import get_logger
from rag.chunking import Chunk, count_tokens, load_corpus

DATA_DIR = Path(__file__).parent / "data"
UPLOAD_BATCH = 100
log = get_logger("rag.ingest")


def summarise(chunks: list[Chunk]) -> None:
    sizes = [count_tokens(c.content) for c in chunks]
    print(f"{len(chunks)} chunks from {len({c.source for c in chunks})} sources")
    print(f"tokens per chunk: min {min(sizes)}, max {max(sizes)}, avg {sum(sizes) // len(sizes)}")
    print("by topic:", dict(Counter(c.topic for c in chunks)))
    print("by language:", dict(Counter(c.language for c in chunks)))
    print("CWE ids covered:", len({cwe for c in chunks for cwe in c.cwe_id}))


def ingest(recreate: bool = False) -> int:
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient

    from common.azure_clients import search_credential
    from rag.embeddings import make_embedder
    from rag.index_schema import build_index

    s = get_settings()
    if not s.search_endpoint:
        raise SystemExit("SEARCH_ENDPOINT is empty: paste your AI Search URL into infra/phase1-outputs.env")
    chunks = load_corpus(DATA_DIR)
    summarise(chunks)

    cred = search_credential()
    index_client = SearchIndexClient(s.search_endpoint, cred)
    if recreate and s.search_index in set(index_client.list_index_names()):
        index_client.delete_index(s.search_index)
        print(f"deleted index {s.search_index}")
    index_client.create_or_update_index(build_index(s.search_index, s.embed_dimensions))
    print(f"index ready: {s.search_index}")

    embed = make_embedder(s)
    vectors = embed([c.content for c in chunks])
    docs = [{**c.to_document(), "content_vector": v} for c, v in zip(chunks, vectors, strict=True)]

    search = SearchClient(s.search_endpoint, s.search_index, cred)
    failed = 0
    for i in range(0, len(docs), UPLOAD_BATCH):
        results = search.merge_or_upload_documents(docs[i : i + UPLOAD_BATCH])
        failed += sum(1 for r in results if not r.succeeded)
    print(f"uploaded {len(docs) - failed}/{len(docs)} chunks" + (f", {failed} FAILED" if failed else ""))
    return 1 if failed else 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="only chunk and report; no Azure calls")
    p.add_argument("--recreate", action="store_true", help="delete and rebuild the index")
    a = p.parse_args()
    if a.dry_run:
        chunks = load_corpus(DATA_DIR)
        summarise(chunks)
        for c in chunks:
            print(f"  {c.id:70} {count_tokens(c.content):4} tok  {','.join(c.cwe_id) or '-'}")
        return 0
    return ingest(recreate=a.recreate)


if __name__ == "__main__":
    sys.exit(main())
