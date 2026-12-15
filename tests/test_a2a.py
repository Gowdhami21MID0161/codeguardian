"""Phase 9: agents as separate A2A services. Real uvicorn servers on localhost, real HTTP, real tokens."""

import asyncio
import os
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from common.a2a_auth import AuthError, mint, verify
from common.a2a_client import AgentClient, RemoteSkillError, TransportFailure
from common.a2a_server import create_agent_app
from common.config import ROOT, Settings
from services.agent_host import create_service
from services.agents import REGISTRY, A2AAgents, AgentError, AgentUnavailable
from services.orchestrator.app import create_app
from services.orchestrator.graph import Deps
from services.orchestrator.sinks import LocalReportSink
from services.runtime import AgentInfo, AgentRuntime, SkillInfo
from services.scanner_agent.toolbox import LocalToolbox

SECRET = "test-secret-0123456789-abcdefghijklmnop"  # gitleaks:allow (fake test value)
USER = {"X-User": "dev1"}
needs_tools = pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def serve(app):
    port = free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    )
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "agent did not start"
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        t.join(10)


def settings(tmp_path, **kw) -> Settings:
    base = dict(_env_file=None, repo_work_root=str(tmp_path / "work"), repo_allow_local=True,
                repo_local_source_root=str(ROOT / "evaluation"), memory_backend="memory", use_llm=False,
                allow_debug_hooks=True, a2a_auth_secret=SECRET, a2a_timeout_seconds=30, run_timeout_seconds=300)  # fmt: skip
    return Settings(**{**base, **kw})


# ------------------------------------------------------------------ tokens
def test_token_roundtrip_and_rejections():
    t = mint(SECRET, issuer="orchestrator", audience="scanner", correlation_id="scan-1")
    assert verify(t, SECRET, audience="scanner", allowed_issuers={"orchestrator"})["cid"] == "scan-1"
    cases = [
        (t, dict(audience="pr-gate")),  # replayed against another agent
        (t, dict(allowed_issuers={"someone-else"})),
        (mint(SECRET, issuer="scanner", audience="scanner", correlation_id=None), {}),  # agent calling agent
        (t[:-2] + ("AA" if not t.endswith("AA") else "BB"), {}),  # tampered signature
        (
            mint(SECRET, issuer="orchestrator", audience="scanner", correlation_id=None, ttl=-60),
            {},
        ),  # expired
        ("garbage", {}),
    ]
    for token, override in cases:
        args = {"audience": "scanner", "allowed_issuers": {"orchestrator"}, **override}
        with pytest.raises(AuthError):
            verify(token, SECRET, **args)
    with pytest.raises(AuthError):
        verify(mint("x" * 40, issuer="orchestrator", audience="scanner", correlation_id=None), SECRET,
               audience="scanner", allowed_issuers={"orchestrator"})  # fmt: skip
    with pytest.raises(AuthError):
        mint("short", issuer="orchestrator", audience="scanner", correlation_id=None)


# ------------------------------------------------------------------ one service: card, auth, errors
def test_pr_gate_service_card_auth_and_skill(tmp_path):
    s = settings(tmp_path)
    with serve(create_service("pr-gate", s)) as url:
        card = httpx.get(f"{url}/.well-known/agent-card.json").json()
        assert card["name"] == "pr-gate" and {k["id"] for k in card["skills"]} == {
            "decide_pr",
            "apply_override",
            "start_check",
            "publish_result",
        }
        assert card["supportedInterfaces"][0]["url"].endswith("/a2a")
        assert card["securitySchemes"]["orchestratorToken"]["httpAuthSecurityScheme"]["scheme"] == "bearer"

        rpc = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {}}
        assert httpx.post(f"{url}/a2a", json=rpc).status_code == 401  # no token
        bad = [
            mint(SECRET, issuer="orchestrator", audience="scanner", correlation_id="c"),  # wrong audience
            mint(SECRET, issuer="scanner", audience="pr-gate", correlation_id="c"),  # not the orchestrator
            mint("y" * 40, issuer="orchestrator", audience="pr-gate", correlation_id="c"),  # wrong secret
        ]
        for tok in bad:
            r = httpx.post(
                f"{url}/a2a", json=rpc, headers={"Authorization": f"Bearer {tok}", "X-Correlation-Id": "c"}
            )
            assert r.status_code == 401, r.text
        ok = mint(SECRET, issuer="orchestrator", audience="pr-gate", correlation_id="c")
        r = httpx.post(
            f"{url}/a2a", json=rpc, headers={"Authorization": f"Bearer {ok}", "X-Correlation-Id": "other"}
        )
        assert r.status_code == 401  # correlation id must match the token

        async def calls():
            c = AgentClient(s, "pr-gate", url)
            try:
                crit = {"id": "f1", "category": "vulnerability", "severity": "critical", "title": "t",
                        "file_path": "a.py", "start_line": 1, "end_line": 1, "evidence": "x", "explanation": "e",
                        "suggested_fix": "f", "validated": True, "confidence": 0.9}  # fmt: skip
                out, attempts = await c.call("decide_pr", {"findings": [crit], "report_approved": True,
                                                           "scan_complete": True})  # fmt: skip
                assert out["decision"] == "block" and out["blocking_ids"] == ["f1"] and attempts == 1
                with pytest.raises(RemoteSkillError, match="ValidationError"):  # bad input: not retried
                    await c.call("decide_pr", {"findings": [{"id": "broken"}]})
                with pytest.raises(RemoteSkillError, match="does not offer"):
                    await c.call("rm_rf", {})
            finally:
                await c.aclose()

        asyncio.run(calls())


def test_wrong_agent_behind_url_is_refused(tmp_path):
    s = settings(tmp_path)
    with serve(create_service("pr-gate", s)) as url:

        async def call():
            c = AgentClient(s, "scanner", url)  # the scanner's URL points at the PR gate
            try:
                with pytest.raises(RemoteSkillError, match="expected 'scanner'"):
                    await c.call("static_scan", {"workspace": "x"})
            finally:
                await c.aclose()

        asyncio.run(call())


def test_agent_down_is_retried_once_then_unavailable(tmp_path):
    s = settings(tmp_path, validator_agent_url=f"http://127.0.0.1:{free_port()}")  # nothing listens

    async def call():
        agents = A2AAgents(s)
        try:
            t0 = time.perf_counter()
            with pytest.raises(AgentUnavailable, match="after 2 attempt"):
                await agents.call("validator", "validate_findings", {})
            return time.perf_counter() - t0
        finally:
            await agents.aclose()

    assert asyncio.run(call()) < 20


def test_slow_agent_times_out_retries_once_and_fails(tmp_path):
    calls = []

    async def slow(_p):
        calls.append(1)
        await asyncio.sleep(5)
        return {}

    info = AgentInfo(
        "pr-gate", "slow", "slow test agent", (SkillInfo("decide_pr", "d", "d"),), needs_toolbox=False
    )

    @contextmanager
    def _unused():
        yield

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def handlers(_s):
        yield {"decide_pr": slow}

    server_settings = settings(tmp_path, a2a_timeout_seconds=30)
    with serve(create_agent_app(info, server_settings, handlers, "http://x")) as url:

        async def call():
            c = AgentClient(settings(tmp_path, a2a_timeout_seconds=1), "pr-gate", url)
            try:
                with pytest.raises(TransportFailure) as e:
                    await c.call("decide_pr", {})
                return e.value.attempts
            finally:
                await c.aclose()

        assert asyncio.run(call()) == 2 and len(calls) == 2


def test_server_refuses_to_start_without_secret(tmp_path):
    app = create_service("pr-gate", settings(tmp_path, a2a_auth_secret=None))
    with pytest.raises(RuntimeError, match="A2A_AUTH_SECRET"), TestClient(app):
        pass


# ------------------------------------------------------------------ the whole scan over A2A
@contextmanager
def agent_fleet(tmp_path, skip: set[str] = frozenset(), github=None):
    """All five agents as real services sharing the scan workspace (as repo-mcp does in compose)."""
    s = settings(tmp_path)
    runtime = AgentRuntime(settings=s, toolbox=LocalToolbox(s), use_llm=False, github=github)
    urls, stack = {}, []
    try:
        for name in REGISTRY:
            if name in skip:
                urls[name] = f"http://127.0.0.1:{free_port()}"  # down
                continue
            cm = serve(create_service(name, s, runtime=runtime))
            urls[name] = cm.__enter__()
            stack.append(cm)
        yield urls
    finally:
        for cm in reversed(stack):
            cm.__exit__(None, None, None)


def orchestrator(tmp_path, urls: dict[str, str], github=None, **extra) -> TestClient:
    keys = {"scanner": "scanner_agent_url", "validator": "validator_agent_url", "report": "report_agent_url",
            "report-validator": "report_validator_agent_url", "pr-gate": "pr_gate_agent_url"}  # fmt: skip
    s = settings(tmp_path, agent_transport="a2a", **{keys[k]: v for k, v in urls.items()}, **extra)
    sink = LocalReportSink(tmp_path / "reports")

    def deps(settings_, tb, store):
        if github is not None:  # PR head = the seeded repo (no network)
            clone = tb.repo.clone_repo
            seeded = str(ROOT / "evaluation" / "seeded_repo")
            tb.repo.clone_repo = lambda url, ref="main", name=None: clone(seeded, "main", name)
        return Deps(settings=settings_, toolbox=tb, store=store, sink=sink, use_llm=False,
                    agents=A2AAgents(settings_), github=github)  # fmt: skip

    return TestClient(create_app(s, deps), headers={"X-User": "dev"})


def wait(c, sid, timeout=240) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = c.get(f"/scans/{sid}").json()
        if st["status"] not in ("queued", "running"):
            return st
        time.sleep(0.2)
    raise AssertionError(st)


@needs_tools
def test_scan_travels_all_agents_over_a2a_with_one_correlation_id(tmp_path):
    """Phase 9 checkpoint (in-process version): Orchestrator -> Scanner -> Validator -> Report ->
    Report Validator -> PR Gate, A2A only; every hop carries the scan id."""
    with agent_fleet(tmp_path) as urls, orchestrator(tmp_path, urls) as c:
        r = c.post("/scans", json={"repo_url": "local:seeded_repo", "mode": "pr", "changed_files": ["app/db/users.py"]},
                   headers=USER)  # fmt: skip
        sid = r.json()["scan_id"]
        st = wait(c, sid)
        assert st["status"] == "awaiting_review" and st["decision"]["decision"] == "block"
        path = [(h["agent"], h["skill"]) for h in st["hops"]]
        assert path == [("scanner", "static_scan"), ("validator", "validate_findings"), ("report", "build_report"),
                        ("report-validator", "validate_report"), ("pr-gate", "decide_pr")]  # fmt: skip
        assert {h["correlation_id"] for h in st["hops"]} == {sid}
        assert all(h["transport"] == "a2a" and h["ok"] for h in st["hops"])
        rep = c.get(f"/scans/{sid}/report").json()
        assert rep["findings"] and {f["file_path"] for f in rep["findings"]} == {"app/db/users.py"}

        r = c.post(f"/scans/{sid}/override", json={"approve": True, "reason": "accepted for hotfix SEC-9"},
                   headers={"X-User": "lead1"})  # fmt: skip
        assert r.json()["status"] == "overridden"
        st = c.get(f"/scans/{sid}").json()
        assert st["hops"][-1]["skill"] == "apply_override" and st["decision"]["override"]["user"] == "lead1"


@needs_tools
def test_corrupt_report_loops_over_a2a_then_fails_closed(tmp_path):
    with agent_fleet(tmp_path) as urls, orchestrator(tmp_path, urls) as c:
        sid = c.post("/scans", json={"repo_url": "local:seeded_repo", "debug_corrupt_report": "always"},
                     headers=USER).json()["scan_id"]  # fmt: skip
        st = wait(c, sid)
        assert st["status"] == "failed" and st["report_attempts"] == 3
        skills = [h["skill"] for h in st["hops"]]
        assert skills.count("build_report") == 3 and skills.count("validate_report") == 3


@needs_tools
def test_validator_down_fails_closed(tmp_path):
    """Stop one agent -> timeout/connection error, retry once, fail closed (PR blocked, no report)."""
    with agent_fleet(tmp_path, skip={"validator"}) as urls, orchestrator(tmp_path, urls) as c:
        sid = c.post("/scans", json={"repo_url": "local:seeded_repo", "mode": "pr", "changed_files": ["app/db/users.py"]},
                     headers=USER).json()["scan_id"]  # fmt: skip
        st = wait(c, sid)
        assert st["status"] == "failed" and st["decision"]["fail_closed"]
        assert any("agent unavailable after 2 attempt" in e for e in st["errors"])
        bad = [h for h in st["hops"] if not h["ok"]]
        assert bad and bad[0]["agent"] == "validator" and bad[0]["attempts"] == 2
        assert c.get(f"/scans/{sid}/report").status_code == 409
        assert not (tmp_path / "work" / sid).exists()  # workspace still cleaned up


def test_local_transport_records_hops_too(tmp_path):
    """In-process mode exercises the same skills and JSON round trip."""
    s = settings(tmp_path)
    from services.agents import LocalAgents, recording_hops

    agents = LocalAgents(AgentRuntime(settings=s, toolbox=LocalToolbox(s), use_llm=False))

    async def go():
        with recording_hops() as hops:
            out = await agents.call("pr-gate", "decide_pr", {"findings": [], "report_approved": True,
                                                             "scan_complete": True})  # fmt: skip
            with pytest.raises(AgentError):
                await agents.call("pr-gate", "nope", {})
        return out, hops

    out, hops = asyncio.run(go())
    assert out["decision"] == "approve" and hops[0]["transport"] == "local"


@needs_tools
def test_github_pr_over_a2a_pr_gate_writes_github(tmp_path):
    """Phase 10 over A2A: the webhook-started scan reaches GitHub only through the PR Gate agent."""
    from tests.test_pr_gate import SECRET, FakeGitHub, event, post

    gh = FakeGitHub(["app/db/users.py"])
    extra = {"webhook_secret": SECRET, "github_installation_id": 42}
    with agent_fleet(tmp_path, github=gh) as urls, orchestrator(tmp_path, urls, github=gh, **extra) as c:
        sid = post(c, event()).json()["scan_id"]
        st = wait(c, sid)
        assert st["status"] == "awaiting_review"
        skills = [(h["agent"], h["skill"]) for h in st["hops"]]
        assert skills[0] == ("pr-gate", "start_check") and skills[-1] == ("pr-gate", "publish_result")
        assert gh.checks[1]["conclusion"] == "failure" and gh.reviews[-1]["event"] == "REQUEST_CHANGES"
