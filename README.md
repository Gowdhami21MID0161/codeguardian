# CodeGuardian AI

Agentic code review, vulnerability scanning and **pull request security gate** on Microsoft Azure.

Static analysers find the evidence, AI agents explain, prioritise and validate it, and **plain code makes
the PR decision**: a PR with a validated critical/major vulnerability, bug or error gets a failed check
and *Changes requested*; a clean PR gets a green check and *Approved*. Anything that fails, times out or
cannot be validated is **blocked** (fail closed).

## Architecture

```mermaid
flowchart LR
    GH[GitHub<br/>pull request] -- webhook (HMAC) --> O
    U[Reviewer / CLI] -- HTTPS + API key --> O
    subgraph ACA[Azure Container Apps environment]
        O[Orchestrator<br/>LangGraph + FastAPI<br/>only public app]
        O -- A2A + signed token --> S[Scanner agent]
        O -- A2A --> V[Code Validator agent]
        O -- A2A --> R[Report agent]
        O -- A2A --> RV[Report Validator agent]
        O -- A2A --> P[PR Gate agent]
        S -- MCP --> RM[repo-mcp]
        S -- MCP --> AM[analysis-mcp<br/>Semgrep Bandit pip-audit<br/>Gitleaks Ruff]
        V -- MCP --> RM
        P -- MCP --> GM[github-mcp]
        RM --- W[(Azure Files<br/>scan workspace)]
        AM -. read only .- W
    end
    S --> AOAI[Azure OpenAI<br/>gpt-4.1-mini]
    S --> AIS[Azure AI Search<br/>security knowledge RAG]
    V --> AOAI
    RV -. optional .-> F[Foundry Agent Service<br/>hosted report validator]
    O --> C[(Cosmos DB<br/>runs findings feedback checkpoints)]
    O --> B[(Blob Storage<br/>reports)]
    GM -- checks + review --> GH
    ACA -. secrets .- KV[Key Vault]
    ACA -. metrics, logs .- AI[Application Insights]
```

Scan flow (LangGraph): `open_pr → prepare_repo → scan → scan_files (parallel per file group) →
validate_findings → build_report ⇄ validate_report (≤ 2 rebuilds) → decide_pr → publish / notify_github`,
with `fail` (block) and `human_review` (interrupt, reviewer override stored in Cosmos DB).

| Component | Role |
|---|---|
| Scanner agent | Runs all analysers (fail closed), ranks risky files, LangChain agent reviews them with RAG and read-only tools; every AI finding must quote code at the reported lines |
| Code Validator | Re-checks every finding, removes false positives, adjusts severity; tool-backed critical/major vulnerabilities cannot be dismissed |
| Report agent / Report Validator | Builds the report (Markdown, JSON); the validator checks counts, paths and claims and forces a rebuild (max 2) |
| PR Gate | Deterministic policy (`services/pr_gate_agent/policy.py`), posts check run + annotations + review with a write-scoped GitHub token |
| Memory | Cosmos DB: scan runs, findings (new / existing / fixed / suppressed), reviewer feedback, LangGraph checkpoints |

Details: [docs/project_walkthrough.md](docs/project_walkthrough.md) (what each phase built and why),
[docs/security_review.md](docs/security_review.md), [docs/design_note.md](docs/design_note.md),
[docs/phase11_maf_vs_langgraph.md](docs/phase11_maf_vs_langgraph.md).

## Gate policy (spec §4.4)

| Situation | Decision |
|---|---|
| Any validated critical/major vulnerability, bug or error | **BLOCK** (check failure, REQUEST_CHANGES) |
| Only minor findings / code smells | APPROVE with warnings |
| No findings | APPROVE |
| Scan failed, timed out, over budget, or report validation failed | **BLOCK** (fail closed, not overridable) |
| Reviewer override of a block | APPROVE, with reason + user + time stored in Cosmos DB |

## Run locally

Prerequisites: Python 3.11+ (3.14 used), Git, Docker Desktop (optional).

```powershell
python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
python -m venv .venv-tools; .\.venv-tools\Scripts\python.exe -m pip install -r requirements-tools.txt   # analysers
Copy-Item .env.example .env    # then fill endpoints and (local only) keys
.\.venv\Scripts\python.exe -m pytest                     # unit + integration tests (offline)
.\.venv\Scripts\python.exe infra\check_all.py            # every phase checkpoint, names what is missing
```

Offline API (no Azure needed):

```powershell
$env:REPO_ALLOW_LOCAL="true"; $env:REPO_LOCAL_SOURCE_ROOT="$PWD\evaluation"; $env:MEMORY_BACKEND="memory"; $env:USE_LLM="false"
.\.venv\Scripts\python.exe -m uvicorn services.orchestrator.app:app --port 8000
# POST http://127.0.0.1:8000/scans {"repo_url": "local:seeded_repo"}  header X-User: dev
```

Full stack in Docker (9 containers): `$env:A2A_AUTH_SECRET=<32+ random chars>; docker compose up --build -d --wait`,
then `.\.venv\Scripts\python.exe infra\phase9_check.py`.

## Deploy to Azure

1. Create the resources in the portal: [infra/phase12_azure_setup.md](infra/phase12_azure_setup.md)
   (registry, Container Apps environment, managed identity, storage, Key Vault, roles).
2. `.\infra\phase12_deploy.ps1` — builds the 9 images in ACR (tagged with the git commit) and creates or
   updates the 9 Container Apps (only the orchestrator public; secrets as Key Vault references).
3. `.\.venv\Scripts\python.exe infra\phase12_check.py --url https://orchestrator.<domain> --repo https://github.com/<you>/<repo>`
4. Set the GitHub App webhook URL to `https://orchestrator.<domain>/webhooks/github`.
5. Monitoring: [infra/phase13_azure_setup.md](infra/phase13_azure_setup.md) (Application Insights,
   workbook `infra/phase13_workbook.json`, budget alert).

## API (orchestrator)

All routes except `/health` and `/webhooks/github` need `Authorization: Bearer <api key>` in Azure.

| Method | Path | Purpose |
|---|---|---|
| POST | `/scans` `{"repo_url", "ref"}` | Full scan of a repository you own |
| GET | `/scans/{id}` | Status, decision, hops (A2A trace), errors |
| GET | `/scans/{id}/report?format=json\|md` | Validated report |
| POST | `/scans/{id}/override` `{"approve", "reason"}` | Reviewer decision on a blocked PR |
| POST | `/github/{owner}/{repo}/pulls/{n}/scan` | Scan a PR manually |
| POST | `/webhooks/github` | GitHub App webhook (HMAC verified) |
| POST/GET | `/repos/{owner}/{name}/feedback`, `/runs` | False positives, run history |

## Configuration reference

Read by `common/config.py` (env vars > `.env` > `infra/phase1-outputs.env`). Main keys:

| Key | Meaning |
|---|---|
| `AOAI_ENDPOINT`, `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT` | Azure OpenAI (Foundry) endpoint and deployment names |
| `SEARCH_ENDPOINT`, `SEARCH_INDEX`, `RAG_TOP_K`, `RAG_ENABLED` | Knowledge base |
| `COSMOS_ENDPOINT`, `COSMOS_DB`, `MEMORY_BACKEND` | Memory (`memory` locally, `cosmos` in Azure) |
| `BLOB_ACCOUNT_URL`, `REPORT_SINK` | Reports (`local` or `blob`) |
| `IDENTITY_CLIENT_ID` | Managed identity used in Azure |
| `AOAI_API_KEY`, `SEARCH_API_KEY`, `COSMOS_KEY` | Local development only (gitignored `.env`) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | Service principal for local Entra-only APIs and deployment |
| `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_PRIVATE_KEY(_PATH)`, `WEBHOOK_SECRET` | GitHub App |
| `REPO_ALLOWED_OWNERS` | Owners that may be scanned |
| `API_KEYS`, `REQUIRE_API_AUTH`, `ORCHESTRATOR_API_TOKEN` | Orchestrator API keys (server) / this machine's key (client) |
| `A2A_AUTH_SECRET`, `AGENT_TRANSPORT` | Agent-to-agent token secret; `local` or `a2a` |
| `REPORT_VALIDATOR_BACKEND`, `FOUNDRY_PROJECT_ENDPOINT` | `local` or `foundry` (hosted agent) |
| `MAX_FILES`, `MAX_LLM_FILES`, `MAX_TOKENS_PER_FILE`, `MAX_TOKENS_PER_SCAN`, `MAX_TOOL_CALLS_PER_FILE`, `MAX_REPORT_RETRIES`, `SCAN_TIMEOUT_SECONDS`, `RUN_TIMEOUT_SECONDS` | Limits; exceeding any fails closed |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Telemetry export (off when empty) |

## Evaluation

| What | Command | Result file |
|---|---|---|
| Precision / recall / F1 vs ground truth (32 seeded defects) | `python -m services.scanner_agent.run --local evaluation/seeded_repo --evaluate` | `evaluation/results/` |
| Prompt versions × retrieval settings | `python -m evaluation.compare --repeats 2` | `evaluation/results/comparison.md` |
| RAG retrieval quality | `python -m evaluation.rag_eval` | console |
| 10-PR gate accuracy and latency | `python -m evaluation.pr_set create --push`, then `run` | `docs/pr_eval.csv` |

Summary of results: [docs/evaluation_sheet.md](docs/evaluation_sheet.md).

## Repository layout

```
common/          Finding model, config, logging, Azure clients, evidence, A2A auth/server/client, telemetry
mcp_servers/     repo_mcp, analysis_mcp, github_mcp (MCP over HTTP)
rag/             knowledge documents, chunking, ingest, hybrid retrieval tool
memory/          Cosmos DB tables, store, finding tracking, feedback API, LangGraph checkpointer
services/        scanner_agent, validator_agent, report_agent, report_validator_agent (+ Foundry),
                 pr_gate_agent, orchestrator (graph, app, webhook), maf (Agent Framework variant)
evaluation/      seeded_repo, ground_truth.csv, evaluate, compare, pr_set, rag_eval
infra/           phase guides, check_all, deploy script, app definitions, workbook
tests/           pytest suite
docs/            walkthrough, design note, security review, evaluation sheet, demo script
```

## Rules the code enforces

Evidence first · one `Finding` schema · the gate is code · repository content is untrusted data · scanned
code is never executed · no secrets in code, images or git · path safety · limits everywhere, fail closed ·
least privilege. See [CLAUDE.md](CLAUDE.md) for the full rules and per-phase notes.
