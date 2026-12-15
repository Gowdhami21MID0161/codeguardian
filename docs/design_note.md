# CodeGuardian AI — design note

What we built, the decisions behind it, what worked, what did not, and what we would improve.

## 1. Core decisions

| Decision | Why |
|---|---|
| **Analysers first, LLM second** | Semgrep, Bandit, pip-audit, Gitleaks and Ruff give hard, reproducible evidence. The LLM adds logic bugs the tools miss and explains every finding, but each LLM finding must quote code that exists at the reported lines (`common/evidence.py anchor`), and unknown CWEs are dropped. The model cannot invent a file, line or CWE |
| **The gate is code** | `services/pr_gate_agent/policy.py` is a pure function of validated findings and scan/report status. No prompt, comment or model output can change the decision. Proven by the prompt-injection tests (`tests/test_phase13.py`) and the MAF `PolicyGuard` test |
| **Fail closed everywhere** | Analyser crash, scanned nothing, LLM error on a file, validation incomplete, report rejected twice, timeout, token budget exceeded → BLOCK. A green check must mean "checked", never "something broke" |
| **One `Finding` schema** | Every agent exchanges `common.models.Finding` (Pydantic), over A2A as JSON. One fingerprint (file + rule/CWE + normalised code) tracks a finding across scans |
| **Validation in two layers** | Code Validator for findings (tool-backed critical/major vulnerabilities cannot be dismissed), Report Validator for the report (mechanical checks in code + LLM judgement, max 2 rebuilds) |
| **Memory owned by the orchestrator** | Agents are stateless; Cosmos DB access stays in one service. Feedback (false positive) suppresses by fingerprint; suppressed is never counted as fixed |
| **LangGraph as orchestrator** | Conditional edges for the rebuild loop, `Send` fan-out per file group, `interrupt()` for reviewer override, our own Cosmos checkpointer for resume |
| **A2A between services, MCP for tools** | Agents are separate services (scale, isolation); every call carries a short-lived HMAC token (audience, issuer, correlation id). Tools are MCP servers so agents never touch the filesystem or GitHub directly |
| **Least privilege** | Only the orchestrator is public; GitHub read and write tokens are separate and only the PR Gate writes; analysis-mcp mounts the workspace read-only; secrets are Key Vault references |

## 2. What worked

- **Evidence anchoring** removed invented findings completely; the few LLM findings rejected each run were
  quotes that did not match the code.
- **Recall:** static analysers alone 69%; with the LLM review 75–84% of the 32 seeded defects, 93% of the
  vulnerabilities, precision 92–97%.
- **Report validator loop:** a deliberately corrupted report is always caught and rebuilt; "always corrupt"
  fails closed after 3 attempts.
- **Determinism where it matters:** the same seeded repo gives the same gate decision through LangGraph,
  both MAF workflows, in-process and over A2A in Docker.
- **The 10-PR set** gets the expected decision from the analysers alone (`tests/test_pr_set.py`), so the LLM
  can only add findings to a PR decision, never remove the tool-backed ones.

## 3. What did not work (and the fix)

| Problem | Fix |
|---|---|
| Validator v1 rejected 2 real defects (unused import, too many parameters): it read "is real" as "is a security problem" | Validator v2: "real" holds for every category; importance is expressed by severity |
| Real defects were scored as false positives because of the wrong category (DEBUG mode as code smell) | Shared category definitions (`CATEGORY_GUIDE`) in scanner and validator prompts; validator may correct the category of LLM findings only; fingerprint independent of category |
| Speculative "resource leak if an exception occurs" findings | Scanner rule: no speculative findings |
| Sync Azure credential blocked the event loop (polls took 1.9 s) | Async token provider + startup warm-up (61 ms) |
| A2A data parts turned integers into floats | Raw `application/json` parts |
| `langchain-mcp-adapters` and Semgrep pin `mcp<2` | Own MCP client; analysers in a separate environment / image venv |
| gpt-4.1-mini varies run to run at temperature 0 (recall 75–84%) | Reported as a range; Phase 13 comparison runs every variant 3 times |

## 4. LangGraph vs Microsoft Agent Framework

Full comparison: [phase11_maf_vs_langgraph.md](phase11_maf_vs_langgraph.md). Short version: LangGraph stays
the orchestrator (conditional edges, data-driven fan-out, interrupt, custom checkpointer). MAF is the best
fit for the tool-using PR Gate agent: its function middleware pins every GitHub write to the code decision,
so even a model that tries to approve or post elsewhere produces exactly the policy result. The Report
Validator can run as a Foundry-hosted agent with a pinned version and prompt hash.

## 5. Limitations and improvements

1. **Recall is close to the 80% target, not far above it.** Next steps: run the LLM on more files
   (`MAX_LLM_FILES`), a second pass on files with tool findings, or a stronger model for the review step.
2. **Ground truth is one seeded repository** (32 defects); results may not transfer. A larger benchmark
   (e.g. OWASP Benchmark, real CVE-fix commits) would make the numbers more trustworthy.
3. **One managed identity for all apps**; per-app identities would let RBAC enforce "only the orchestrator
   touches Cosmos".
4. **Orchestrator runs one replica** (in-process scan tasks and webhook de-duplication); move both to
   Cosmos / a queue (Service Bus) to scale out.
5. **API keys** for the public API; Entra ID sign-in (Container Apps auth) for human reviewers.
6. **Networking:** private endpoints and a VNet-integrated environment would remove public data-plane access.
7. **Python only.** The analysers and prompts are Python-focused; other languages need their own rules.
