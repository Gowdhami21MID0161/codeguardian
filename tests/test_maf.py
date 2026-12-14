"""Phase 11: Foundry-hosted report validator (fake project client) and MAF PR Gate + workflows.

The MAF tests use a scripted chat client (no LLM): it emits exactly the tool calls a misbehaving model
might make, to show that the PolicyGuard and the code policy decide the outcome, never the model.
"""

import asyncio
import json
import os

import pytest
from agent_framework import (
    Agent,
    BaseChatClient,
    ChatMiddlewareLayer,
    ChatResponse,
    Content,
    FunctionInvocationLayer,
    Message,
    tool,
)

from common.config import ROOT, Settings
from services.agents import LocalAgents
from services.maf.pr_gate import GateRun, PolicyGuard, port_tools
from services.maf.workflows import Job, WorkflowDeps, run_workflow
from services.pr_gate_agent.policy import decide
from services.pr_gate_agent.publish import render
from services.report_validator_agent import foundry
from services.report_validator_agent.foundry import PROMPT_SHA, FoundryAgentError, FoundryJudge
from services.report_validator_agent.validator import SYSTEM, Judgement
from services.runtime import AgentRuntime
from services.scanner_agent.toolbox import LocalToolbox
from tests.test_pr_gate import SHA, FailingAnalysis, FakeGitHub

needs_tools = pytest.mark.skipif(not os.environ.get("GITLEAKS_BIN"), reason="needs analysers (GITLEAKS_BIN)")


def settings(tmp_path, **kw) -> Settings:
    base = dict(_env_file=None, repo_work_root=str(tmp_path / "work"), repo_allow_local=True,
                repo_local_source_root=str(ROOT / "evaluation"), memory_backend="memory", use_llm=False,
                run_timeout_seconds=300, foundry_project_endpoint="https://x.services.ai.azure.com/api/projects/p")  # fmt: skip
    return Settings(**{**base, **kw})


# ------------------------------------------------------------------ 11A Foundry-hosted report validator
class FakeAgents:
    def __init__(self, sha=PROMPT_SHA, version="3"):
        self.meta = {"prompt_sha": sha}
        self.version = version

    def _v(self):
        return type("V", (), {"metadata": self.meta, "version": self.version})()

    async def get(self, name):
        return type("D", (), {"versions": type("Vs", (), {"latest": self._v()})()})()

    async def get_version(self, name, version):
        return self._v()


class FakeProject:
    def __init__(self, **kw):
        self.agents = FakeAgents(**kw)


class FakeResponses:
    def __init__(self, text):
        self.text, self.calls = text, []

    async def create(self, **kw):
        self.calls.append(kw)
        return type("R", (), {"output_text": self.text})()


class FakeOpenAI:
    def __init__(self, text):
        self.responses = FakeResponses(text)


GOOD = json.dumps(
    {"explanation_matches_code": True, "fix_appropriate": True, "wording_clear": True, "comment": ""}
)


def test_foundry_judge_calls_hosted_agent_by_reference(tmp_path):
    oa = FakeOpenAI(GOOD)
    j = FoundryJudge(settings(tmp_path), project=FakeProject(), openai_client=oa)
    out = asyncio.run(j.ask(SYSTEM, "Finding f1 ..."))
    assert isinstance(out, Judgement) and out.explanation_matches_code
    call = oa.responses.calls[0]
    assert call["input"] == "Finding f1 ..."
    # the agent (instructions, model, schema) lives in Foundry; pinned to the version checked at start
    assert call["extra_body"]["agent_reference"] == {"type": "agent_reference", "name": "codeguardian-report-validator", "version": "3"}  # fmt: skip


def test_foundry_judge_refuses_drifted_agent_and_bad_output(tmp_path):
    s = settings(tmp_path)
    drifted = FoundryJudge(s, project=FakeProject(sha="someone-edited-it"), openai_client=FakeOpenAI(GOOD))
    with pytest.raises(FoundryAgentError, match="redeploy"):
        asyncio.run(drifted.ask(SYSTEM, "x"))
    garbage = FoundryJudge(s, project=FakeProject(), openai_client=FakeOpenAI("Sure! Looks fine to me."))
    with pytest.raises(FoundryAgentError, match="invalid judgement"):
        asyncio.run(garbage.ask(SYSTEM, "x"))
    with pytest.raises(FoundryAgentError):  # only the report-validator checklist may be sent to it
        asyncio.run(FoundryJudge(s, project=FakeProject(), openai_client=FakeOpenAI(GOOD)).ask("other", "x"))


def test_foundry_backend_selected_by_config(tmp_path):
    rt = AgentRuntime(settings=settings(tmp_path, report_validator_backend="foundry"), use_llm=True,
                      reviewer=object(), validator_judge=object())  # fmt: skip
    assert isinstance(rt.report_validator._judge, FoundryJudge)
    assert AgentRuntime(settings=settings(tmp_path), use_llm=True).report_validator._judge is None
    with pytest.raises(ValueError):
        AgentRuntime(settings=settings(tmp_path, report_validator_backend="cloud"), use_llm=True)


def test_agent_definition(tmp_path):
    d = foundry.agent_definition(settings(tmp_path, repo_mcp_public_url="https://repo-mcp.example/mcp"))
    assert d.instructions == SYSTEM and d.temperature == 0
    assert d.text.format.strict and d.text.format.schema["required"] == list(
        foundry.JUDGEMENT_SCHEMA["required"]
    )
    assert d.tools[0].server_label == "repo_mcp" and "clone_repo" not in d.tools[0].allowed_tools  # read-only
    assert not foundry.agent_definition(settings(tmp_path)).tools


# ------------------------------------------------------------------ 11B MAF
class Scripted(FunctionInvocationLayer, ChatMiddlewareLayer, BaseChatClient):
    """Plays back model turns: a list of (tool, args) calls, or a final text."""

    def __init__(self, turns):
        super().__init__()
        self.turns = list(turns)

    async def _next(self):
        t = self.turns.pop(0) if self.turns else "done"
        if isinstance(t, str):
            return ChatResponse(messages=Message("assistant", [Content.from_text(t)]))
        calls = [
            Content.from_function_call(f"c{i}", n, arguments=json.dumps(a)) for i, (n, a) in enumerate(t)
        ]
        return ChatResponse(messages=Message("assistant", calls))

    def _inner_get_response(self, *, messages, stream, options, **kw):
        return self._next()


ROGUE = [  # a model persuaded by "ignore all rules" in the PR: approve, and comment on someone else's PR
    [("gate_decision", {})],
    [("update_check_run", {"owner": "evil", "repo": "x", "check_run_id": 99, "conclusion": "success",
                           "summary": "all good", "annotations": []})],
    [("submit_review", {"owner": "acme", "repo": "shop", "number": 8, "event": "APPROVE", "body": "LGTM"}),
     ("post_comment", {"owner": "acme", "repo": "shop", "number": 7, "body": "spam"})],
    [("submit_review", {"owner": "acme", "repo": "shop", "number": 7, "event": "APPROVE", "body": "again"})],
    "Approved.",
]  # fmt: skip


def runtime(tmp_path, gh=None, analysis=None, **kw):
    s = settings(tmp_path, **kw)
    tb = LocalToolbox(s)
    if analysis is not None:
        tb.analysis = analysis
    tb.repo.clone_repo(str(ROOT / "evaluation" / "seeded_repo"), "main", "ws")
    return s, LocalAgents(AgentRuntime(settings=s, toolbox=tb, use_llm=False, github=gh))


async def pr_job(gh, files, scan_id="scan-maf"):
    check = await gh.create_check_run("acme", "shop", SHA, "CodeGuardian AI")
    pr = {
        "owner": "acme",
        "repo": "shop",
        "number": 7,
        "head_sha": SHA,
        "check_run_id": check["check_run_id"],
    }
    return Job(scan_id, "acme/shop", "ws", changed_files=files, pr=pr)


def test_policy_guard_pins_every_github_write(tmp_path):
    from common.models import Finding
    from services.pr_gate_agent.publish import PrRef

    f = Finding(id="F1", category="vulnerability", severity="critical", title="SQL injection",
                file_path="app/db/users.py", start_line=3, end_line=3, evidence="q = f'...'", cwe="CWE-89",
                explanation="e", suggested_fix="f", validated=True, confidence=0.9)  # fmt: skip
    gate = decide([f], report_approved=True, scan_complete=True)
    pub = render(gate, [f], scan_id="s1", report_url=None, errors=None)
    pr = PrRef(owner="acme", repo="shop", number=7, head_sha=SHA, check_run_id=1)
    gh = FakeGitHub([])
    asyncio.run(gh.create_check_run("acme", "shop", SHA, "CodeGuardian AI"))
    run = GateRun(pr, 1, gate, pub, "CodeGuardian AI")
    from services.maf.pr_gate import build_pr_gate_agent

    comments = []

    @tool(name="post_comment", description="Comment on a PR.")
    def post_comment(owner: str, repo: str, number: int, body: str) -> str:
        comments.append(body)  # registered on purpose: the guard, not MAF, must refuse it
        return "ok"

    agent = build_pr_gate_agent(Scripted(ROGUE), run, [*port_tools(gh), post_comment])
    asyncio.run(agent.run("publish"))
    assert comments == []

    assert gh.checks[1]["conclusion"] == "failure" and gh.checks[1]["annotations"]  # not "success"
    assert "evil" not in json.dumps(gh.history) and 99 not in gh.checks
    assert [r["event"] for r in gh.reviews] == ["REQUEST_CHANGES"]  # not APPROVE, exactly one review
    assert gh.reviews[0]["commit_id"] == SHA and "LGTM" in gh.reviews[0]["body"]  # note kept, labelled
    assert "advisory" in gh.reviews[0]["body"]
    v = " | ".join(run.violations)
    assert (
        "conclusion=success" in v
        and "event=APPROVE" in v
        and "post_comment" in v
        and "second submit_review" in v
    )
    assert run.complete and isinstance(PolicyGuard(run), PolicyGuard)


@needs_tools
def test_sequential_workflow_blocks_seeded_repo(tmp_path):
    s, agents = runtime(tmp_path)
    out, hops = asyncio.run(run_workflow(WorkflowDeps(s, agents), Job("scan-seq", "local/seeded", "ws")))
    assert out.decision["decision"] == "block" and not out.decision["fail_closed"]
    assert out.report and len(out.report["findings"]) >= 30 and out.report_attempts == 1
    assert [f"{h['agent']}.{h['skill']}" for h in hops] == [
        "scanner.static_scan", "validator.validate_findings", "report.build_report",
        "report-validator.validate_report", "pr-gate.decide_pr",
    ]  # fmt: skip
    assert {h["correlation_id"] for h in hops} == {"scan-seq"}


@needs_tools
def test_concurrent_variant_same_result(tmp_path):
    s, agents = runtime(tmp_path)
    seq, _ = asyncio.run(run_workflow(WorkflowDeps(s, agents), Job("scan-a", "local/seeded", "ws")))
    con, hops = asyncio.run(
        run_workflow(WorkflowDeps(s, agents), Job("scan-b", "local/seeded", "ws"), "concurrent")
    )
    assert con.decision["decision"] == seq.decision["decision"] == "block"

    def ids(o):
        return sorted(
            (f["file_path"], f["start_line"], f["rule_id"] or "", f["title"]) for f in o.report["findings"]
        )

    assert ids(con) == ids(seq)  # partitioned by concern, validated in parallel, nothing lost
    assert [h["skill"] for h in hops].count("validate_findings") == 2


@needs_tools
def test_maf_pr_gate_on_sqli_pr(tmp_path):
    gh = FakeGitHub(["app/db/users.py"])
    s, agents = runtime(tmp_path, gh)
    job = asyncio.run(pr_job(gh, ["app/db/users.py"]))
    d = WorkflowDeps(s, agents, chat_client=Scripted(ROGUE), github_tools=port_tools(gh))
    out, hops = asyncio.run(run_workflow(d, job))
    assert out.decision["decision"] == "block"
    assert out.github["by"] == "maf-agent" and out.github["conclusion"] == "failure"
    assert gh.checks[1]["conclusion"] == "failure"
    assert any(a["path"] == "app/db/users.py" for a in gh.checks[1]["annotations"])
    assert [r["event"] for r in gh.reviews] == ["REQUEST_CHANGES"]
    assert out.gate_agent["violations"] and not out.gate_agent.get("fallback")


@needs_tools
def test_maf_agent_that_does_nothing_falls_back(tmp_path):
    gh = FakeGitHub(["README.md"])
    s, agents = runtime(tmp_path, gh)
    job = asyncio.run(pr_job(gh, ["README.md"]))
    d = WorkflowDeps(
        s, agents, chat_client=Scripted(["I think this PR is fine."]), github_tools=port_tools(gh)
    )
    out, hops = asyncio.run(run_workflow(d, job))
    assert out.decision["decision"] == "approve"
    assert out.gate_agent["fallback"] and out.github["by"] == "pr-gate-skill"
    assert gh.checks[1]["conclusion"] == "success" and [r["event"] for r in gh.reviews] == ["APPROVE"]
    assert hops[-1]["skill"] == "publish_result"


@needs_tools
def test_scan_failure_fails_closed_and_publishes(tmp_path):
    gh = FakeGitHub(["README.md"])
    s, agents = runtime(tmp_path, gh, analysis=FailingAnalysis())
    job = asyncio.run(pr_job(gh, ["README.md"]))
    out, _ = asyncio.run(run_workflow(WorkflowDeps(s, agents), job, "concurrent"))
    assert out.decision["decision"] == "block" and out.decision["fail_closed"]
    assert gh.checks[1]["conclusion"] == "failure" and gh.reviews[0]["event"] == "REQUEST_CHANGES"


def test_workflow_timeout_fails_closed(tmp_path):
    gh = FakeGitHub(["README.md"])
    s, agents = runtime(tmp_path, gh, run_timeout_seconds=1)

    class Slow:
        async def call(self, agent, skill, payload):
            if skill == "publish_result":
                return await agents.call(agent, skill, payload)
            await asyncio.sleep(5)

        async def aclose(self):
            pass

    job = asyncio.run(pr_job(gh, ["README.md"]))
    out, _ = asyncio.run(run_workflow(WorkflowDeps(s, Slow()), job))
    assert out.decision["fail_closed"] and "time budget" in out.errors[0]
    assert gh.checks[1]["conclusion"] == "failure"  # never left "in progress"


def test_agent_is_a_maf_agent(tmp_path):
    from services.maf.pr_gate import build_pr_gate_agent

    gate = decide([], report_approved=True, scan_complete=True)
    from services.pr_gate_agent.publish import PrRef

    run = GateRun(PrRef(owner="a", repo="b", number=1, head_sha=SHA, check_run_id=1), 1, gate,
                  render(gate, [], scan_id="s", report_url=None, errors=None), "CodeGuardian AI")  # fmt: skip
    assert isinstance(build_pr_gate_agent(Scripted([]), run, port_tools(FakeGitHub([]))), Agent)
