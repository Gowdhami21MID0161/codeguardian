import asyncio
from datetime import UTC, datetime, timedelta
from typing import TypedDict

import httpx
import pytest
from fastapi import FastAPI
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from common.config import ROOT, Settings
from common.fingerprint import fingerprint
from common.models import Finding
from memory.api import build_router
from memory.checkpointer import DocCheckpointSaver
from memory.store import MemoryStore, RunRecord
from memory.tables import CosmosTable, InMemoryTable, StoreUnavailable, cosmos_tables, in_memory_tables
from memory.tracking import track
from services.report_agent.report import ReportGenerator, render_markdown
from services.report_validator_agent.validator import mechanical_checks
from services.scanner_agent.toolbox import LocalToolbox
from services.validator_agent.feedback import FeedbackEntry
from services.validator_agent.validator import CodeValidator, ValidationResult

REPO = "acme/shop"


def f(i: int, path="app/a.py", line=None, evidence=None, **kw) -> Finding:
    base = dict(id=f"f{i}", category="bug", severity="major", title=f"issue {i}", file_path=path,
                start_line=line or i, end_line=line or i, evidence=evidence or f"x{i} = {i}", explanation="e",
                rule_id=f"ruff:R{i}", suggested_fix="fix", validated=True, confidence=0.8)  # fmt: skip
    return Finding(**{**base, **kw})


def run(scan_id: str, minutes: int = 0, status="approved", mode="full") -> RunRecord:
    t = datetime(2026, 12, 14, tzinfo=UTC) + timedelta(minutes=minutes)
    return RunRecord(id=scan_id, repo=REPO, status=status, mode=mode, started_at=t, finished_at=t)


@pytest.fixture
def store():
    return MemoryStore(in_memory_tables())


# ------------------------------------------------------------------ tables
def test_in_memory_table_query_semantics():
    t = InMemoryTable("repo")
    for i in range(5):
        t.upsert({"id": f"d{i}", "repo": "r", "type": "x" if i % 2 else "y", "n": i})
    t.upsert({"id": "other", "repo": "q", "type": "x", "n": 9})
    assert [d["id"] for d in t.query("r", {"type": "x"}, "n", True)] == ["d3", "d1"]
    assert [d["n"] for d in t.query("r", None, "n", False, 2, ("n", 3))] == [0, 1]
    assert t.get("q", "other")["n"] == 9 and t.get("r", "other") is None
    with pytest.raises(ValueError):
        t.query("r", {"type = 'x' OR 1=1 --": 1})
    with pytest.raises(ValueError):
        t.upsert({"id": "z"})  # missing partition key


class FakeContainer:
    def __init__(self):
        self.calls = []

    def query_items(self, query, parameters, partition_key):
        self.calls.append((query, parameters, partition_key))
        return [{"id": "a", "repo": "r", "_rid": "x", "_etag": "y"}]


def test_cosmos_table_builds_parameterised_queries():
    c = FakeContainer()
    t = CosmosTable(c, "repo")
    out = t.query("r'; DROP", {"type": "run", "mode": "full"}, "finished_at", True, 5, ("checkpoint_id", "z"))
    sql, params, pk = c.calls[0]
    assert sql == ("SELECT * FROM c WHERE c.repo = @pk AND c.type = @w0 AND c.mode = @w1 AND c.checkpoint_id < @lt "
                   "ORDER BY c.finished_at DESC OFFSET 0 LIMIT 5")  # fmt: skip
    assert {"name": "@pk", "value": "r'; DROP"} in params and pk == "r'; DROP"  # values never in the SQL text
    assert out == [{"id": "a", "repo": "r"}]  # Cosmos system fields stripped
    with pytest.raises(ValueError):
        t.query("r", order_by="x; DROP")


def test_cosmos_requires_endpoint():
    with pytest.raises(StoreUnavailable, match="COSMOS_ENDPOINT"):
        cosmos_tables(Settings(_env_file=None, cosmos_endpoint=None))
    with pytest.raises(StoreUnavailable):
        MemoryStore({"runs": InMemoryTable("repo")})


# ------------------------------------------------------------------ store
def test_runs_and_baseline(store):
    asyncio.run(store.save_run(run("s1", 0), [f(1), f(2)], {"f1": "new", "f2": "new"}))
    asyncio.run(store.save_run(run("s2", 5, status="failed"), [f(1)]))
    asyncio.run(store.save_run(run("pr1", 6, mode="pr"), [f(3)]))
    asyncio.run(store.save_run(run("s3", 10), [f(1)], {"f1": "existing"}))

    last = asyncio.run(store.last_run(REPO, exclude="s3"))
    assert last.id == "s1"  # failed runs and PR runs are not a baseline; current run excluded
    assert asyncio.run(store.last_run(REPO)).id == "s3"
    assert set(last.seen) == {fingerprint(f(1)), fingerprint(f(2))}
    assert [r.id for r in asyncio.run(store.list_runs(REPO))] == ["s3", "pr1", "s2", "s1"]
    assert {x.id for x in asyncio.run(store.run_findings(REPO, "s1"))} == {"f1", "f2"}
    hist = asyncio.run(store.history(REPO, fingerprint(f(1))))
    assert [h["scan_id"] for h in hist] == ["s1", "s2", "s3"] and hist[-1]["status"] == "existing"
    assert asyncio.run(store.last_run("other/repo")) is None


def test_feedback_latest_wins(store):
    fp = fingerprint(f(1))
    t0 = datetime(2026, 12, 14, tzinfo=UTC)
    asyncio.run(store.add_feedback(FeedbackEntry(repo=REPO, fingerprint=fp, kind="false_positive", user="a",
                                                 reason="r", created_at=t0)))  # fmt: skip
    assert fp in asyncio.run(store.suppressions(REPO))
    asyncio.run(store.add_feedback(FeedbackEntry(repo=REPO, fingerprint=fp, kind="fixed", user="b", reason="r",
                                                 created_at=t0 + timedelta(hours=1))))  # fmt: skip
    assert asyncio.run(store.suppressions(REPO)) == {}
    assert len(asyncio.run(store.list_feedback(REPO))) == 2


# ------------------------------------------------------------------ tracking
def test_track_new_existing_fixed():
    prev = run("s1")
    prev.seen = {fingerprint(x): None for x in []}
    asyncio.run(MemoryStore(in_memory_tables()).save_run(prev, [f(1), f(2), f(3)]))
    moved = f(1, line=40, id="f1b")  # same code, new line -> still existing
    h = track([moved, f(4)], prev, suppressed_fps={fingerprint(f(3))})
    assert h.status == {"f1b": "existing", "f4": "new"} and h.baseline_scan_id == "s1"
    assert [x.id for x in h.fixed] == ["f2"]  # f3 was suppressed, not fixed
    assert track([f(1)], None).status == {"f1": "new"}


def test_report_shows_tracking(store):
    prev = run("s1")
    asyncio.run(store.save_run(prev, [f(1), f(2)]))
    findings = [f(1), f(5)]
    h = track(findings, prev)
    v = ValidationResult(repo=REPO, complete=True, findings=findings)
    r = asyncio.run(ReportGenerator(use_llm=False).build("s2", v, history=h))
    assert r.status == {"f1": "existing", "f5": "new"} and [x.id for x in r.fixed] == ["f2"]
    md = render_markdown(r)
    assert "`EXISTING` issue 1" in md and "1 new, 1 existing, 1 fixed" in md and "Fixed since s1" in md
    raw = r.model_dump(mode="json")
    raw["status"]["ghost"] = "new"
    _, defects = mechanical_checks(raw)
    assert [(d.kind, d.blocking) for d in defects] == [("dangling_reference", False)]


# ------------------------------------------------------------------ feedback API
@pytest.fixture
def client(store):
    asyncio.run(store.save_run(run("s1"), [f(1)]))
    app = FastAPI()
    app.include_router(build_router(lambda: store))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


def call(client, method, url, **kw):
    async def go():
        async with client as c:
            return await c.request(method, url, **kw)

    return asyncio.run(go())


def test_api_feedback_flow(client, store):
    fp = fingerprint(f(1))
    body = {"fingerprint": fp, "kind": "false_positive", "reason": "test fixture, not production code"}
    r = call(client, "POST", "/repos/acme/shop/feedback", json=body, headers={"X-User": "dev1"})
    assert r.status_code == 201 and r.json()["user"] == "dev1" and r.json()["repo"] == REPO
    assert fp in asyncio.run(store.suppressions(REPO))


@pytest.mark.parametrize(
    "url, body, headers, code",
    [
        ("/repos/acme/shop/feedback", {"fingerprint": "0" * 24, "kind": "false_positive", "reason": "xyz"},
         {"X-User": "dev1"}, 404),  # unknown fingerprint
        ("/repos/acme/shop/feedback", {"fingerprint": "nothex", "kind": "false_positive", "reason": "xyz"},
         {"X-User": "dev1"}, 422),
        ("/repos/acme/shop/feedback", {"fingerprint": "0" * 24, "kind": "ignore_forever", "reason": "xyz"},
         {"X-User": "dev1"}, 422),
        ("/repos/acme/shop/feedback", {"fingerprint": "0" * 24, "kind": "fixed", "reason": "xyz"}, {}, 401),
        ("/repos/acme/shop/feedback", {"fingerprint": "0" * 24, "kind": "fixed", "reason": "xyz"},
         {"X-User": "a b"}, 401),
    ],
)  # fmt: skip
def test_api_rejects_bad_requests(client, url, body, headers, code):
    assert call(client, "POST", url, json=body, headers=headers).status_code == code


def test_api_runs(client):
    r = call(client, "GET", "/repos/acme/shop/runs")
    assert r.status_code == 200 and r.json()[0]["id"] == "s1"


def test_api_run_not_found_and_bad_ids(client):
    assert call(client, "GET", "/repos/acme/shop/runs/nope").status_code == 404


def test_api_bad_repo_segment(client):
    assert call(client, "GET", "/repos/ac$me/shop/runs").status_code == 422


# ------------------------------------------------------------------ checkpointer
class S(TypedDict):
    steps: list[str]


def _graph():
    g = StateGraph(S)
    g.add_node("scan", lambda s: {"steps": [*s["steps"], "scan"]})
    g.add_node("review", lambda s: {"steps": [*s["steps"], f"review:{interrupt('ok?')}"]})
    g.add_node("publish", lambda s: {"steps": [*s["steps"], "publish"]})
    g.add_edge(START, "scan")
    g.add_edge("scan", "review")
    g.add_edge("review", "publish")
    g.add_edge("publish", END)
    return g


def test_checkpointer_interrupt_resume_with_new_saver():
    table = InMemoryTable("thread_id")
    cfg = {"configurable": {"thread_id": "scan-1"}}
    first = asyncio.run(_graph().compile(checkpointer=DocCheckpointSaver(table)).ainvoke({"steps": []}, cfg))
    assert "__interrupt__" in first
    saver = DocCheckpointSaver(table)  # e.g. after a restart
    graph = _graph().compile(checkpointer=saver)
    state = graph.get_state(cfg)
    assert state.next == ("review",) and state.values["steps"] == ["scan"]
    out = asyncio.run(graph.ainvoke(Command(resume="yes"), cfg))
    assert out["steps"] == ["scan", "review:yes", "publish"]

    history = list(saver.list(cfg))
    assert len(history) >= 4 and history[0].checkpoint["id"] > history[-1].checkpoint["id"]
    assert len(list(saver.list(cfg, limit=2))) == 2
    assert all(
        t.checkpoint["id"] < history[1].checkpoint["id"] for t in saver.list(cfg, before=history[1].config)
    )
    assert all(t.metadata["source"] == "loop" for t in saver.list(cfg, filter={"source": "loop"}))
    assert saver.get_tuple(history[2].config).checkpoint["id"] == history[2].checkpoint["id"]

    saver.delete_thread("scan-1")
    assert saver.get_tuple(cfg) is None and table.query("scan-1") == []


def test_checkpointer_writes_idempotent_and_guards():
    saver = DocCheckpointSaver(InMemoryTable("thread_id"))
    cfg = {"configurable": {"thread_id": "t", "checkpoint_ns": "", "checkpoint_id": "c1"}}
    saver.put_writes(cfg, [("a", 1)], "task")
    saver.put_writes(cfg, [("a", 2)], "task")  # regular write: first one kept
    saver.put_writes(cfg, [("__error__", "e1")], "task")
    saver.put_writes(cfg, [("__error__", "e2")], "task")  # special write: overwritten
    docs = {d["channel"]: d for d in saver.t.query("t", {"type": "writes"})}
    assert saver._load(docs["a"]["value"]) == 1 and saver._load(docs["__error__"]["value"]) == "e2"
    with pytest.raises(ValueError):
        list(saver.list(None))
    with pytest.raises(ValueError):
        DocCheckpointSaver(InMemoryTable("repo"))


def test_checkpoint_of_a_large_scan_fits_in_one_cosmos_item():
    """667 analyser findings (a real repo) once made the checkpoint > 2 MB and crashed the scan."""
    import base64

    from memory.tables import MAX_DOC_BYTES

    saver = DocCheckpointSaver(InMemoryTable("thread_id"))
    big = [f(i, path=f"pkg/module_{i % 150}.py", line=i % 400 + 1, evidence=f"value_{i} = compute(x, y)  # " + "z" * 1500)
           for i in range(1500)]  # fmt: skip
    state = {"findings": [x.model_dump(mode="json") for x in big]}
    raw = len(saver.serde.dumps_typed(state)[1])
    dumped = saver._dump(state)
    assert raw > MAX_DOC_BYTES > len(dumped["b"])  # would not fit uncompressed; does compressed
    assert saver._load(dumped) == state
    legacy = {"t": "json", "b": base64.b64encode(b'{"a": 1}').decode()}  # stored before compression
    assert saver._load(legacy) == {"a": 1}


# ------------------------------------------------------------------ validator workspace handling (regressions)
@pytest.fixture
def tb(tmp_path):
    s = Settings(_env_file=None, repo_work_root=str(tmp_path / "w"), repo_allow_local=True,
                 repo_local_source_root=str(ROOT / "evaluation"))  # fmt: skip
    t = LocalToolbox(s)
    asyncio.run(t.clone_repo(str(ROOT / "evaluation" / "seeded_repo"), "main", "ws1"))
    return t, s


def _real():
    line = (ROOT / "evaluation/seeded_repo/app/db/users.py").read_text(encoding="utf-8").splitlines()[14]
    return f(1, path="app/db/users.py", line=15, evidence=line.strip(), validated=False, confidence=0.0)


def test_validator_separates_repo_identity_from_workspace(tb):
    t, s = tb
    store = MemoryStore(in_memory_tables())
    asyncio.run(store.add_feedback(FeedbackEntry(repo=REPO, fingerprint=fingerprint(_real()), kind="accepted_risk",
                                                 user="lead", reason="legacy admin tool")))  # fmt: skip
    res = asyncio.run(
        CodeValidator(t, s, feedback=store, use_llm=False).validate(REPO, [_real()], workspace="ws1")
    )
    assert res.complete and res.suppressed and res.suppressed[0].user == "lead" and res.findings == []


def test_validator_fails_closed_when_workspace_unreadable(tb):
    """Regression: an unreadable workspace used to reject every finding as 'file does not exist' (approve)."""
    t, s = tb
    res = asyncio.run(CodeValidator(t, s, use_llm=False).validate(REPO, [_real()], workspace="missing-ws"))
    assert not res.complete and res.findings and not res.findings[0].validated and res.rejected == []


def test_validator_reads_files_beyond_truncated_listing(tb):
    """Regression: with a capped file listing, real findings in unlisted files must not be rejected."""
    t, s = tb
    s2 = s.model_copy(update={"max_files": 1})
    t.repo.s = s2
    res = asyncio.run(CodeValidator(t, s2, use_llm=False).validate(REPO, [_real()], workspace="ws1"))
    assert res.complete and len(res.findings) == 1 and res.findings[0].validated
