# CodeGuardian AI — security review (Phase 13)

Reviewed against the spec's non-negotiable rules and the deployed shape from Phase 12. Each control names
the code or test that enforces it. "Open" items are listed at the end.

## 1. Identity and secrets

| Control | How | Evidence |
|---|---|---|
| No keys in Azure | Containers use the user-assigned managed identity `id-codeguard` (`IDENTITY_CLIENT_ID`) for Azure OpenAI, AI Search, Cosmos DB, Blob and Foundry. API keys are never copied into app definitions | `infra/aca_apps.py shared_env`, `tests/test_aca_apps.py::test_shared_env_never_copies_keys` |
| Secrets only in Key Vault | `a2a-auth-secret`, `api-keys`, `webhook-secret`, `github-app-key`, `appinsights-connection-string` are Key Vault references resolved by Container Apps with the identity; values never appear in YAML, images or git | `tests/test_aca_apps.py::test_secrets_are_key_vault_references_never_values` |
| Secrets scoped per service | GitHub App key only in repo-mcp and github-mcp; webhook secret and API keys only in the orchestrator | `test_github_key_only_reaches_github_facing_servers` |
| No secrets in git | `.env`, `*.pem` gitignored; pre-commit runs Gitleaks + private-key detection on every commit | `.pre-commit-config.yaml`, `.gitleaks.toml` |
| Secrets masked in output | Logs and reports mask secrets; secret findings show masked evidence | `common/logging.py`, `common/evidence.py`, `tests/test_validation.py` |
| Local development | Portal keys only in the gitignored `.env`; the service principal is for local Entra-only APIs and deployment | `common/azure_clients.py` |

## 2. Network and ingress (rule 9)

| Control | How | Evidence |
|---|---|---|
| Single public entry point | Only the orchestrator has external ingress; 8 other apps are internal to the environment | `test_nine_apps_and_only_orchestrator_is_public`, `infra/phase12_check.py` step 3 |
| HTTPS only in public | Orchestrator ingress `allowInsecure: false` | same test |
| API authentication | Bearer API keys (`API_KEYS`, constant-time compare); `REQUIRE_API_AUTH=true` refuses the dev `X-User` header; every scan/report/override route needs a caller | `memory/api.py current_user`, `tests/test_api_auth.py` |
| Webhook authenticity | HMAC-SHA256 over the raw body checked first; missing secret → 503; bad signature → 401; only own installation; de-duplicated | `services/orchestrator/webhook.py`, `tests/test_pr_gate.py` |
| Agent-to-agent auth | Short-lived HMAC token per call: audience = agent, issuer = orchestrator, correlation id = scan id | `common/a2a_auth.py`, `tests/test_a2a.py` |

## 3. GitHub least privilege

| Control | How |
|---|---|
| Separate read / write tokens | Installation tokens are minted per scope: read {contents, pull_requests} for scanning, write {checks, pull_requests} only for the PR Gate (`common/github_app.py`) |
| Writes only by the PR Gate | The orchestrator's GitHub port is read-only; check runs and reviews go through the PR Gate agent |
| App permissions | Checks RW, Pull requests RW, Contents R, Metadata R; installed on selected repositories only |
| Scope of scanning | `REPO_ALLOWED_OWNERS` allow-list; clone only from `REPO_ALLOWED_HOSTS` (github.com) |

## 4. Untrusted repository content (rules 4, 5, 7)

| Control | How | Evidence |
|---|---|---|
| Code is data | Every prompt wraps repository content in `<untrusted_file>` delimiters it cannot close; system prompts say never to follow it | `common/llm.py untrusted`, scanner/validator prompts |
| Prompt injection cannot change the gate | Decision is code (`pr_gate_agent/policy.py`); tool-backed critical/major vulnerabilities cannot be dismissed by the LLM; the MAF PR Gate agent's GitHub writes are pinned to the code decision | `tests/test_phase13.py` (injection repo is blocked; a fooled validator keeps the SQL injection), `tests/test_maf.py` (PolicyGuard) |
| Never execute scanned code | Analysers parse only; they run in analysis-mcp, which mounts the workspace read-only (`work-ro`) | `infra/aca_apps.py`, `test_workspace_rw_for_repo_mcp_readonly_for_analysers` |
| Repo config ignored | Analysers ignore the repo's own config, ignore files and inline suppressions | `mcp_servers/analysis_mcp` flags |
| Path safety | File tools resolve paths and reject anything outside the workspace | `common/sandbox.py`, `tests/test_sandbox.py`, `tests/test_repo_mcp.py` |
| No invented evidence | Every LLM finding must quote code at the reported lines; unknown CWEs are dropped | `common/evidence.py anchor`, scanner tests |

## 5. Limits and fail closed (rules 3, 8)

Max files, file size, tokens per file, **tokens per scan (`MAX_TOKENS_PER_SCAN`, new in Phase 13)**, tool
calls per file, LLM files per scan, report rebuilds (2), per-node deadline and whole-run timeout, A2A
timeout → one retry → fail. Any failure, timeout, analyser crash, incomplete validation or rejected report
→ **BLOCK**. Debug hooks are off in Azure (`ALLOW_DEBUG_HOOKS=false`, checked by `phase12_check.py`).

## 6. Containers and supply chain

| Control | How |
|---|---|
| Non-root, slim images | `python:3.11-slim`, user 10001, pinned requirements, `/health` + probes |
| Image provenance | Built in ACR by `az acr build`, tagged with the git commit; pulled with the identity (AcrPull), no registry passwords |
| Image vulnerability scan | Microsoft Defender for Containers on the registry (optional, `infra/phase13_azure_setup.md` step 3); otherwise run pip-audit on the requirement files |
| Dependency audit | pip-audit is one of the analysers; the project's own requirements can be audited the same way |

## 7. Cost controls

Per-scan token budget (fail closed), max LLM-reviewed files (8), file-size limit, concurrency limits,
Container Apps scale 1–5 (orchestrator 1), Azure budget alert on the resource group
(`infra/phase13_azure_setup.md` step 2), workbook tile "Tokens and cost per scan".

## Open items

1. One managed identity is shared by all apps, so RBAC cannot stop an agent from calling Cosmos; the code
   keeps memory in the orchestrator only. Improvement: one identity per app.
2. Container Apps ingress limits a request to 240 s; a very slow A2A call fails closed (retried once).
3. The environment uses public networking with internal ingress; a VNet-integrated environment with
   private endpoints for Cosmos, Search, Storage and Key Vault would remove public data-plane access.
4. API keys are shared secrets; Entra ID (Easy Auth) for human users would add per-user sign-in.
5. Webhook de-duplication is in memory (orchestrator runs one replica for this reason).
