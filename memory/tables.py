"""A narrow document-table interface with two implementations: in-memory (tests, offline runs) and
Cosmos DB (Azure). Everything in memory/ is written against `DocTable`, so the logic is tested offline
and the Cosmos adapter stays thin.

Cosmos containers (create them in the portal; data-plane RBAC cannot create containers):
    database  COSMOS_DB (default "codeguardian")
    runs         partition key /repo
    findings     partition key /repo
    feedback     partition key /repo
    checkpoints  partition key /thread_id
"""

from __future__ import annotations

import copy
import re
import threading
from typing import Any, Protocol

from common.config import Settings, get_settings

CONTAINERS = {"runs": "repo", "findings": "repo", "feedback": "repo", "checkpoints": "thread_id"}
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MAX_DOC_BYTES = 1_800_000  # Cosmos item limit is 2 MB


class StoreUnavailable(RuntimeError):
    """Memory backend missing or misconfigured. Callers fail closed."""


class DocTable(Protocol):
    pk_field: str

    def upsert(self, doc: dict) -> None: ...
    def get(self, pk: str, doc_id: str) -> dict | None: ...
    def query(
        self,
        pk: str,
        where: dict[str, Any] | None = None,
        order_by: str | None = None,
        desc: bool = False,
        limit: int | None = None,
        less_than: tuple[str, Any] | None = None,
    ) -> list[dict]: ...
    def delete(self, pk: str, doc_id: str) -> None: ...


def _check_field(name: str) -> str:
    if not _FIELD.match(name):
        raise ValueError(f"invalid field name {name!r}")
    return name


class InMemoryTable:
    def __init__(self, pk_field: str):
        self.pk_field = pk_field
        self._docs: dict[tuple[str, str], dict] = {}
        self._lock = threading.Lock()

    def upsert(self, doc: dict) -> None:
        if not doc.get("id") or self.pk_field not in doc:
            raise ValueError(f"document needs 'id' and '{self.pk_field}'")
        with self._lock:
            self._docs[(doc[self.pk_field], doc["id"])] = copy.deepcopy(doc)

    def get(self, pk: str, doc_id: str) -> dict | None:
        with self._lock:
            d = self._docs.get((pk, doc_id))
        return copy.deepcopy(d) if d else None

    def query(self, pk, where=None, order_by=None, desc=False, limit=None, less_than=None) -> list[dict]:
        for f in [*(where or {}), *([order_by] if order_by else []), *([less_than[0]] if less_than else [])]:
            _check_field(f)
        with self._lock:
            docs = [copy.deepcopy(d) for (p, _), d in self._docs.items() if p == pk]
        docs = [d for d in docs if all(d.get(k) == v for k, v in (where or {}).items())]
        if less_than:
            docs = [d for d in docs if d.get(less_than[0]) is not None and d[less_than[0]] < less_than[1]]
        if order_by:
            docs.sort(key=lambda d: (d.get(order_by) is None, d.get(order_by)), reverse=desc)
        return docs[:limit] if limit else docs

    def delete(self, pk: str, doc_id: str) -> None:
        with self._lock:
            self._docs.pop((pk, doc_id), None)


class CosmosTable:
    """Cosmos DB container (sync SDK; callers wrap calls in asyncio.to_thread). Parameterised queries only."""

    def __init__(self, container, pk_field: str):
        self.c = container
        self.pk_field = pk_field

    def upsert(self, doc: dict) -> None:
        self.c.upsert_item(doc)

    def get(self, pk: str, doc_id: str) -> dict | None:
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            return _strip(self.c.read_item(item=doc_id, partition_key=pk))
        except CosmosResourceNotFoundError:
            return None

    def query(self, pk, where=None, order_by=None, desc=False, limit=None, less_than=None) -> list[dict]:
        clauses, params = [f"c.{_check_field(self.pk_field)} = @pk"], [{"name": "@pk", "value": pk}]
        for i, (k, v) in enumerate((where or {}).items()):
            clauses.append(f"c.{_check_field(k)} = @w{i}")
            params.append({"name": f"@w{i}", "value": v})
        if less_than:
            clauses.append(f"c.{_check_field(less_than[0])} < @lt")
            params.append({"name": "@lt", "value": less_than[1]})
        # field names are allow-listed by _check_field; every value is a @parameter
        sql = "SELECT * FROM c WHERE " + " AND ".join(clauses)  # noqa: S608
        if order_by:
            sql += f" ORDER BY c.{_check_field(order_by)} {'DESC' if desc else 'ASC'}"
        if limit:
            sql += f" OFFSET 0 LIMIT {int(limit)}"
        items = self.c.query_items(query=sql, parameters=params, partition_key=pk)
        return [_strip(d) for d in items]

    def delete(self, pk: str, doc_id: str) -> None:
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            self.c.delete_item(item=doc_id, partition_key=pk)
        except CosmosResourceNotFoundError:
            pass


def _strip(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if not k.startswith("_")}  # Cosmos system fields (_rid, _etag, ...)


def in_memory_tables() -> dict[str, DocTable]:
    return {name: InMemoryTable(pk) for name, pk in CONTAINERS.items()}


def cosmos_tables(settings: Settings | None = None) -> dict[str, DocTable]:
    """Connect keylessly and check every container exists with the right partition key."""
    from azure.cosmos import CosmosClient
    from azure.cosmos.exceptions import CosmosHttpResponseError

    from common.azure_clients import cosmos_credential

    s = settings or get_settings()
    if not s.cosmos_endpoint:
        raise StoreUnavailable("COSMOS_ENDPOINT is not configured (infra/phase1-outputs.env)")
    db = CosmosClient(s.cosmos_endpoint, credential=cosmos_credential()).get_database_client(s.cosmos_db)
    tables: dict[str, DocTable] = {}
    for name, pk in CONTAINERS.items():
        container = db.get_container_client(name)
        try:
            props = container.read()
        except CosmosHttpResponseError as e:
            raise StoreUnavailable(
                f"Cosmos container {s.cosmos_db}/{name} is not reachable ({e.status_code}). Create it with "
                f"partition key /{pk} and grant 'Cosmos DB Built-in Data Contributor'."
            ) from e
        paths = props.get("partitionKey", {}).get("paths", [])
        if paths != [f"/{pk}"]:
            raise StoreUnavailable(f"container {name} has partition key {paths}, expected ['/{pk}']")
        tables[name] = CosmosTable(container, pk)
    return tables


def open_tables(backend: str, settings: Settings | None = None) -> dict[str, DocTable]:
    if backend == "memory":
        return in_memory_tables()
    if backend == "cosmos":
        return cosmos_tables(settings)
    raise ValueError(f"unknown memory backend {backend!r}")
