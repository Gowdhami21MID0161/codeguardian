# CodeGuardian AI — what we built in Phases 1–11, where it lives, and why

CodeGuardian AI reviews Python code for security holes and bugs, writes a checked report, and acts as a
**security gate on GitHub pull requests**: a PR with a serious problem gets a red check and "Changes
requested"; a clean PR gets a green check and "Approved". Static analysers find the evidence, the AI
explains and checks it, and the final PR decision is made by plain code, never by the AI.

Status (verified 14 Dec 2026): Phases 1–9 done and tested live; Phases 10 and 11 code done and tested
offline, each waiting for one resource you create (GitHub App; service principal). Phases 12–14 not started.

---

## 1. Accounts and resources you created (and where their values are saved)

| What | Where it is | What it is for | Saved where |
|---|---|---|---|
| **Azure subscription** | portal.azure.com | Pays for and holds every Azure resource | — |
| **Foundry (Azure AI Services) resource** `gowdhami-foundary` | Azure portal | Hosts the AI models and the Foundry project | Endpoint in `.env` (`AOAI_ENDPOINT`), key in `.env` (`AOAI_API_KEY`) |
| ↳ model deployment **gpt-4.1-mini** | inside `gowdhami-foundary` | The "brain": explains, prioritises and validates findings | name in `.env` (`CHAT_DEPLOYMENT`) |
| ↳ model deployment **text-embedding-3-small** | inside `gowdhami-foundary` | Turns text into 1,536 numbers so we can search knowledge by meaning | name in `.env` (`EMBED_DEPLOYMENT`) |
| ↳ **Foundry project** `Azure-proj` | inside `gowdhami-foundary` | Hosts the Report Validator as a managed agent (Phase 11) | `.env` (`FOUNDRY_PROJECT_ENDPOINT`) |
| **Azure AI Search** `srch-codeguard-gowdhami` | Azure portal | Knowledge base (RAG): OWASP / CWE / fix guidance the AI cites | endpoint + key in `.env` (`SEARCH_ENDPOINT`, `SEARCH_API_KEY`) |
| ↳ index `security-knowledge` | inside AI Search | 70 knowledge chunks (created by our code, Phase 4) | — |
| **Cosmos DB** `cosmosdb-gowdhami` (NoSQL, serverless) | Azure portal | Memory: scan history, findings, reviewer feedback, workflow checkpoints | endpoint + key in `.env` (`COSMOS_ENDPOINT`, `COSMOS_KEY`) |
| ↳ database `codeguardian` + containers `runs`, `findings`, `feedback` (key `/repo`), `checkpoints` (key `/thread_id`) | inside Cosmos | One container per kind of data | — |
| **GitHub account** + repo `Gowdhami21MID0161/codeguardian` | github.com | Holds the project code; PR #1 is the Phase 10 test PR | remote `origin` in git |

**Why keys in `.env`:** this machine cannot run `az login`, so local runs use the portal keys. `.env` is
listed in `.gitignore`, so it never goes to GitHub (checked: no secret file is tracked). In Azure (Phase 12)
the keys are replaced by a managed identity, so no passwords are needed there.

Still to create (you): **GitHub App** (Phase 10) and **service principal** `codeguardian-local` (Phase 11).
Their slots in `.env`: `GITHUB_APP_ID` (line 64), `GITHUB_INSTALLATION_ID` (65), `infra\github-app.pem`,
`AZURE_TENANT_ID` / `AZURE_CLIENT_ID` / `AZURE_CLIENT_SECRET` (95–97). `WEBHOOK_SECRET` (67) and
`REPO_ALLOWED_OWNERS` are already filled.

## 2. Things on this computer

| What | Where | Why |
|---|---|---|
| Project code | `C:\Users\Administrator\Desktop\training\codeguardian-ai` (same as GitHub `main`) | The application |
| `.venv` (Python 3.14) | project folder | Libraries for our code (LangChain, LangGraph, MCP, A2A, Agent Framework, Azure SDKs) |
| `.venv-tools` | project folder | The analysers: Semgrep 1.189, Bandit 1.9.4, pip-audit 2.10.1, Ruff 0.17.7. Kept separate because Semgrep would downgrade our MCP library |
| Gitleaks | pre-commit cache | Finds leaked secrets in scanned code, and blocks secrets in our own commits |
| 9 Docker images `codeguardian/*:dev` | Docker Desktop | One per service, used by the Phase 9 full-stack test |
| `infra/phase1-outputs.env` | project folder (gitignored) | Endpoints and resource names (no secrets) |
| `evaluation/results/` | project folder (gitignored) | Scan reports and check logs |

---

## 3. Phase by phase

### Phase 1 — Azure foundation
**Did:** connected the code to your Foundry models, AI Search and Cosmos; one place that builds every Azure
client (`common/azure_clients.py`): uses the key from `.env` if present, otherwise a service principal or
managed identity. `infra/test_chat.py` proves chat + embeddings work. `infra/check_all.py` runs every
phase's check and names what is missing.
**Why:** every later phase needs the model and the data stores; one client module means one place to switch
from keys (local) to managed identity (Azure).

### Phase 2 — Project skeleton
**Did:** git repo, Python environment, the single **`Finding`** data model (file, lines, category, severity,
CWE, evidence, explanation, fix), settings loader, JSON logging that masks secrets, tests, and pre-commit
hooks (ruff lint/format, Gitleaks, private-key detection).
**Why:** all agents must exchange the same `Finding` (spec rule 2); secrets must never reach git (rule 6).

### Phase 3 — MCP tool servers
**Did:** three MCP servers: **repo-mcp** (list/read/search files; rejects any path outside the workspace),
**analysis-mcp** (runs Semgrep, Bandit, pip-audit, Gitleaks, Ruff and converts their output into `Finding`s;
ignores the scanned repo's own "ignore this" settings), **github-mcp** (PR files, check runs, reviews).
Also the **seeded test repo** with 32 planted defects and `ground_truth.csv` (the answer key).
**Why:** agents use tools through a standard, controlled interface; real analysers give hard evidence so
the AI cannot invent a file, line or CWE (rule 1); path safety (rule 7); scanned code is never executed (rule 5).

### Phase 4 — RAG knowledge base
**Did:** 6 security documents split into 70 chunks with CWE tags, embedded and uploaded to your AI Search
index `security-knowledge`; hybrid search (keywords + meaning). Evaluation: 10 of 10 test questions
return the right document first.
**Why:** the AI explains each finding and its fix from trusted sources and cites them, instead of guessing.

### Phase 5 — Scanner agent
**Did:** inventory files → run analysers (if one fails, the scan fails: "fail closed") → rank risky files →
an AI agent reviews each risky file with read-only tools and the knowledge base → every AI finding must
quote code that really exists at that line, otherwise it is dropped → merge.
**Result:** static analysers alone find 69% of the planted defects; with the AI 75–84% (varies per run),
correct findings 92–97%, security issues found 93%.
**Why:** analysers miss logic bugs; the AI finds them, but only with evidence.

### Phase 6 — Validation agents
**Did:** **Code Validator** (re-checks each finding against the code, removes false positives, adjusts
severity; never dismisses a tool-backed critical/major vulnerability), **Report Generator** (Markdown/JSON
report per the spec's 9 sections), **Report Validator** (checks the report: counts match, paths exist, no
invented items; if wrong, rebuild, at most 2 times, then fail).
Fixed after live testing: the validator had rejected 2 real defects; now 0.
**Why:** the spec requires every finding and every report to be validated before anyone acts on it.

### Phase 7 — Memory (Cosmos DB)
**Did:** stores runs, findings and reviewer feedback; marks each finding **new / existing / fixed /
suppressed** compared with the last scan; a reviewer can mark a false positive and it stays suppressed; our
own LangGraph checkpointer saves workflow state so a paused scan can resume. Tested on your Cosmos
(currently 4 runs, 126 findings, 2 feedback items, 24 checkpoints stored).
**Why:** without memory, the same false positive would come back every scan, and a crashed scan would restart.

### Phase 8 — LangGraph orchestration
**Did:** the workflow: prepare repo → scan (files in parallel) → validate → build report ⇄ validate report
(≤ 2 rebuilds) → PR decision → publish, or human review / fail. Every step has a time limit; any error
→ **BLOCK**. The PR decision is code (`pr_gate_agent/policy.py`): critical/major vulnerability, bug or error →
block; only minor/smells → approve with warnings; nothing → approve; failure → block. HTTP API: start a
scan, get status, get report, override (with reason, user, time).
**Why:** decides order, retries and failure handling; "the gate is code, not the LLM" (rule 3).

### Phase 9 — Agent services + A2A
**Did:** each agent (Scanner, Code Validator, Report Generator, Report Validator, PR Gate) is its own web
service speaking the **A2A** protocol; every call carries a signed token (only the orchestrator may call,
only the intended agent accepts it). Timeout → retry once → fail closed. Dockerfiles for all 9 services and
`docker-compose.yml`: only the orchestrator is reachable from outside, read-only filesystems, no extra
privileges. Tested on the full Docker stack.
**Why:** the spec's architecture is separate agents; separate services can scale and be secured on their
own; one public entry point (rule 9).

### Phase 10 — PR gate on GitHub (code done, live test pending)
**Did:** GitHub webhook endpoint (checks GitHub's signature first; rejects forged calls), handles PR
opened/updated, scans the changed files plus files that import them, then the PR Gate posts a **check run**
(with line annotations) and a **review** (APPROVE or REQUEST_CHANGES). Read and write GitHub permissions are
separate; only the PR Gate can write. Tested with a fake GitHub (14 tests). Pushed the code to your repo and
two test branches; PR #1 (SQL injection) is open.
**Pending (you):** GitHub App + docs PR; then the live test.
**Why:** this is the "security gate" in the project title.

### Phase 11 — Foundry Agent Service + Microsoft Agent Framework (code done, live test pending)
**Did:** (A) the Report Validator's AI judgement can run as an agent hosted in your Foundry project
(`REPORT_VALIDATOR_BACKEND=foundry`); the agent version and prompt are pinned and checked; any error →
report not approved. (B) a second version of the workflow built with **Microsoft Agent Framework**
(sequential and parallel) plus an AI PR Gate agent whose GitHub writes are forced to match the code decision.
Both give the same result as LangGraph (32 findings, BLOCK). Comparison written in
`docs/phase11_maf_vs_langgraph.md`: LangGraph stays the main orchestrator.
**Pending (you):** service principal `codeguardian-local` with the Azure AI User role; then the live test.
**Why:** the spec asks for Foundry-hosted agents and an Agent Framework comparison.

---

## 4. Verification on 14 Dec 2026

| Check | Result |
|---|---|
| Azure OpenAI chat (gpt-4.1-mini) | answers |
| Embeddings (text-embedding-3-small) | 1,536 dimensions |
| AI Search index `security-knowledge` | 70 documents |
| Cosmos `codeguardian` | 4 containers, correct partition keys, data stored |
| Foundry project `Azure-proj` | reachable (asks for an Entra login, as expected) |
| GitHub | local `main` = GitHub `main`; no `.env`, `.pem` or keys in the repo |
| Analysers in `.venv-tools` | Semgrep, Bandit, pip-audit, Ruff installed |
| All phase checks (`infra/check_all.py --docker`) | 20 passed, 0 failed, 2 skipped (GitHub App, service principal) |

Known limits: scanner recall varies 75–84% between runs (target 80%), to be stabilised in Phase 13.
