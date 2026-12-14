# LangGraph vs Microsoft Agent Framework for CodeGuardian AI

Same agents, same A2A transport, same policy code, orchestrated twice:
`services/orchestrator/graph.py` (LangGraph 1.3.3) and `services/maf/workflows.py` (agent-framework-core 1.27.0).
Measured on `evaluation/seeded_repo` with `USE_LLM=false`. Both give the same 32 findings, decision BLOCK, and a report approved on the first attempt.

| | LangGraph (`graph.py`) | MAF (`maf/workflows.py` + `maf/pr_gate.py`) |
|---|---|---|
| **Code size** (non-blank, non-comment lines) | 543. Also covers PR setup, neighbour files, memory/tracking, publish, override, GitHub notify | 298 workflow + 168 PR Gate agent. Covers scan → validate → report → gate → GitHub only |
| **Model** | `StateGraph` over one typed state dict. Nodes return partial updates; reducers merge them, so the fan-in list concatenates with `operator.add` | Executors exchange **typed messages** (`Job → Scanned → Validated → Reported → GateOutcome`) along edges. There is no shared state; each message carries what the next step needs |
| **Sequential** | `add_edge` chain | `WorkflowBuilder.add_chain([...])` |
| **Parallel** | `Send` fan-out, one branch per file group, decided at run time | `add_fan_out_edges` / `add_fan_in_edges`, fixed at build time. The join executor receives `list[Lane]`. Dynamic fan-out by data needs `asyncio.gather` inside an executor (done for LLM file groups) |
| **Loops** (report rebuild ≤ 2) | Conditional edge `validate_report → build_report`, so each attempt is a checkpointed step | Loop inside `ReportExecutor`. Cycles are possible (`max_iterations`), but a cycle of typed messages is clumsier than a conditional edge |
| **Routing / fail closed** | `guarded` decorator plus conditional edges to a `fail` node | A `failed` field travels in every message; every executor short-circuits and the gate turns it into a fail-closed BLOCK. `run_workflow` turns a crash or timeout into BLOCK, and publishes it for PRs |
| **Human-in-the-loop** | `interrupt()` in `human_review`, resumed with `Command(resume=...)` on the same thread | `ctx.request_info(...)` plus `workflow.run(responses=...)` (not used here: overrides stay with the orchestrator's `/override` API) |
| **Checkpointing** | Our own `DocCheckpointSaver` (Cosmos/in-memory). Every super-step is persisted, so a scan resumes after a restart | `CheckpointStorage` (`InMemoryCheckpointStorage`, `FileCheckpointStorage`), passed to the builder. A Cosmos backend would need a custom `CheckpointStorage` |
| **Agents / LLM** | LangChain `create_agent` with structured output, called inside agent services | `Agent(client, instructions, tools, middleware)`. **Function middleware** sees every tool call and can rewrite or refuse it. The PR Gate's `PolicyGuard` pins every GitHub write to the policy result |
| **MCP** | Our own MCP client (`McpToolbox`); `langchain-mcp-adapters` pins `mcp<2` | Built-in `MCPStreamableHTTPTool(url, allowed_tools=...)` works with mcp 2.3 |
| **Observability** | Our JSON logs + hops; LangSmith optional | OpenTelemetry built in (`agent_framework.observability`), spans per agent run and tool call, so it fits App Insights (Phase 13) |
| **Deployment** | Library inside our FastAPI orchestrator container | Same (library). Agents can also be hosted in Foundry (`FoundryAgent`) |
| **Maturity** | Stable API since 1.0; we pin 1.3.3 | Core 1.27 is stable; connectors are versioned separately (openai 1.18, orchestrations 1.4, foundry 2.0) and move fast |

## What we keep

**LangGraph stays the orchestrator.** Its conditional edges, `Send` fan-out by data, `interrupt()` and our Cosmos checkpointer cover the spec's flow (retries, human review, resume after restart) with less ceremony.

**MAF is used where it is strongest: the tool-using PR Gate agent.** Its function middleware enforces "the gate is code" at the tool-call boundary. In `tests/test_maf.py::test_policy_guard_pins_every_github_write`, a model that tries to approve, to write to another repository and to post a comment still produces exactly one failed check and one REQUEST_CHANGES review, and every attempt is recorded as a violation.

## Run it

```powershell
$env:REPO_ALLOW_LOCAL="true"; $env:REPO_LOCAL_SOURCE_ROOT="$PWD\evaluation"
.\.venv\Scripts\python.exe -m services.maf.run --local evaluation/seeded_repo            # both variants
.\.venv\Scripts\python.exe -m pytest tests/test_maf.py -q
```

Versions: agent-framework-core 1.27.0, agent-framework-openai 1.18.2, azure-ai-projects 2.12.0, langgraph 1.3.3.

This comparison was written in Phase 11 of the capstone.
