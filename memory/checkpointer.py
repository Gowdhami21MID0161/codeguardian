"""LangGraph checkpointer on a DocTable (Cosmos container `checkpoints`, partition key /thread_id).

Written in-house against langgraph-checkpoint's BaseCheckpointSaver (4.3) instead of the community
`langgraph-checkpoint-cosmosdb` package, which is a single-author project that also rewrites message
history. One document per checkpoint (state serialised with LangGraph's own serde) and one per pending
write. Thread id = scan id, so a run can resume after a crash or a human-review interrupt.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import zlib
from collections.abc import AsyncIterator, Iterator, Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
)

from memory.tables import MAX_DOC_BYTES, DocTable


def _key(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:40]


class DocCheckpointSaver(BaseCheckpointSaver):
    def __init__(self, table: DocTable, **kwargs):
        super().__init__(**kwargs)
        if table.pk_field != "thread_id":
            raise ValueError("checkpoint table must be partitioned by thread_id")
        self.t = table

    # ------------------------------------------------------------------ serde helpers
    def _dump(self, obj: Any) -> dict:
        # zlib: scan state is mostly repetitive JSON (findings, evidence) and compresses ~10x, which keeps
        # a real repository's checkpoint (hundreds of analyser findings) under the 2 MB Cosmos item limit.
        kind, data = self.serde.dumps_typed(obj)
        return {"t": kind, "z": 1, "b": base64.b64encode(zlib.compress(data, 6)).decode()}

    def _load(self, d: dict) -> Any:
        data = base64.b64decode(d["b"])
        return self.serde.loads_typed((d["t"], zlib.decompress(data) if d.get("z") else data))

    # ------------------------------------------------------------------ sync API
    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        thread_id = config["configurable"]["thread_id"]
        ns = config["configurable"].get("checkpoint_ns", "")
        if cid := get_checkpoint_id(config):
            doc = self.t.get(thread_id, _key("cp", ns, cid))
        else:
            docs = self.t.query(
                thread_id, {"type": "checkpoint", "checkpoint_ns": ns}, "checkpoint_id", True, 1
            )
            doc = docs[0] if docs else None
        return self._tuple(doc) if doc else None

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        if not config or "thread_id" not in config.get("configurable", {}):
            raise ValueError("list() needs a thread_id (cross-thread listing is not supported)")
        thread_id = config["configurable"]["thread_id"]
        where: dict[str, Any] = {"type": "checkpoint"}
        if "checkpoint_ns" in config["configurable"]:
            where["checkpoint_ns"] = config["configurable"]["checkpoint_ns"]
        lt = ("checkpoint_id", get_checkpoint_id(before)) if before and get_checkpoint_id(before) else None
        docs = self.t.query(thread_id, where, "checkpoint_id", True, None, lt)
        n = 0
        for doc in docs:
            tup = self._tuple(doc)
            if filter and not all(tup.metadata.get(k) == v for k, v in filter.items()):
                continue
            yield tup
            n += 1
            if limit and n >= limit:
                return

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        thread_id = config["configurable"]["thread_id"]
        ns = config["configurable"].get("checkpoint_ns", "")
        doc = {
            "id": _key("cp", ns, checkpoint["id"]),
            "type": "checkpoint",
            "thread_id": thread_id,
            "checkpoint_ns": ns,
            "checkpoint_id": checkpoint["id"],
            "parent_checkpoint_id": config["configurable"].get("checkpoint_id"),
            "checkpoint": self._dump(checkpoint),
            "metadata": self._dump(get_checkpoint_metadata(config, metadata)),
        }
        if len(doc["checkpoint"]["b"]) > MAX_DOC_BYTES:
            raise ValueError(
                f"checkpoint for {thread_id} exceeds the Cosmos item limit; keep large data out of state"
            )
        self.t.upsert(doc)
        return {
            "configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": checkpoint["id"]}
        }

    def put_writes(
        self, config: RunnableConfig, writes: Sequence[tuple[str, Any]], task_id: str, task_path: str = ""
    ) -> None:
        thread_id = config["configurable"]["thread_id"]
        ns = config["configurable"].get("checkpoint_ns", "")
        cid = config["configurable"]["checkpoint_id"]
        for idx, (channel, value) in enumerate(writes):
            widx = WRITES_IDX_MAP.get(channel, idx)
            doc_id = _key("wr", ns, cid, task_id, str(widx))
            if widx >= 0 and self.t.get(thread_id, doc_id) is not None:
                continue  # regular writes are idempotent; special (negative) ones overwrite
            dumped = self._dump(value)
            if len(dumped["b"]) > MAX_DOC_BYTES:
                raise ValueError(f"write {channel!r} for {thread_id} exceeds the Cosmos item limit")
            self.t.upsert({
                "id": doc_id, "type": "writes", "thread_id": thread_id, "checkpoint_ns": ns,
                "checkpoint_id": cid, "task_id": task_id, "task_path": task_path, "idx": widx,
                "channel": channel, "value": dumped,
            })  # fmt: skip

    def delete_thread(self, thread_id: str) -> None:
        for doc in self.t.query(thread_id):
            self.t.delete(thread_id, doc["id"])

    def _tuple(self, doc: dict) -> CheckpointTuple:
        thread_id, ns, cid = doc["thread_id"], doc["checkpoint_ns"], doc["checkpoint_id"]
        writes = self.t.query(thread_id, {"type": "writes", "checkpoint_ns": ns, "checkpoint_id": cid})
        writes.sort(key=lambda w: (w["task_id"], w["idx"]))
        parent = doc.get("parent_checkpoint_id")
        return CheckpointTuple(
            config={"configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": cid}},
            checkpoint=self._load(doc["checkpoint"]),
            metadata=self._load(doc["metadata"]),
            parent_config=(
                {"configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": parent}}
                if parent
                else None
            ),
            pending_writes=[(w["task_id"], w["channel"], self._load(w["value"])) for w in writes],
        )

    # ------------------------------------------------------------------ async API (sync SDK in a thread)
    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        items = await asyncio.to_thread(
            lambda: list(self.list(config, filter=filter, before=before, limit=limit))
        )
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self, config: RunnableConfig, writes: Sequence[tuple[str, Any]], task_id: str, task_path: str = ""
    ) -> None:
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        await asyncio.to_thread(self.delete_thread, thread_id)

    def get_next_version(self, current: str | None, channel: None) -> str:
        """Same scheme as LangGraph's InMemorySaver: zero-padded counter + random suffix, sortable."""
        import random

        current_v = (
            0 if current is None else (current if isinstance(current, int) else int(current.split(".")[0]))
        )
        return f"{current_v + 1:032}.{random.random():016}"  # noqa: S311 (not security relevant)
