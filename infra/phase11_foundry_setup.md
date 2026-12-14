# Phase 11A: Report Validator on Foundry Agent Service

You do these steps in the portal. The script in step 3 only creates an **agent version** inside your existing project; it creates no Azure resource.

## 1. Foundry project
Go to https://ai.azure.com → your Foundry resource `gowdhami-foundary`:
- If it has no **project** yet: *+ New project*, e.g. `codeguardian`, on the same resource, so it reuses the `gpt-4.1-mini` deployment.
- Project → **Overview**: copy the **project endpoint**, which looks like `https://<resource>.services.ai.azure.com/api/projects/<project>`.

## 2. Access (RBAC)
Azure portal → the Foundry resource → **Access control (IAM)** → *Add role assignment*:
- **Azure AI User** → yourself (for `az login` runs).
- Later, for Container Apps (Phase 12): **Azure AI User** → the managed identity `id-codeguard`.

## 3. `.env`, then publish and test the agent
```
FOUNDRY_PROJECT_ENDPOINT=https://<resource>.services.ai.azure.com/api/projects/<project>
REPORT_VALIDATOR_BACKEND=foundry
```
```powershell
az login
.\.venv\Scripts\python.exe infra\phase11_foundry_agent.py
```
Expected output:
- `published codeguardian-report-validator version N`.
- A good finding judged correct, and a corrupted finding (wrong explanation and fix) flagged.
- Then `Foundry report validator OK`.

## 4. Playground (spec: good vs corrupted report)
Foundry portal → **Agents** → `codeguardian-report-validator` → *Try in playground*.
- Paste the prompt that `infra/phase11_foundry_agent.py` sends (finding + numbered code).
- The reply is JSON with `explanation_matches_code`, `fix_appropriate`, `wording_clear`, `comment`.
- Do not edit the instructions in the portal. The orchestrator checks `prompt_sha` in the version metadata and refuses an agent whose instructions differ from the code. That refusal means the report is **not approved** (fail closed).

## 5. Optional: repo-mcp as an MCP tool
Foundry calls MCP servers from Azure, so repo-mcp must be reachable over HTTPS (Phase 12, Container Apps).
- Then set `REPO_MCP_PUBLIC_URL=https://<repo-mcp>/mcp` and rerun step 3.
- The agent gets only the read-only tools `read_file`, `search_code` and `list_files`.

## 6. Tracing
Foundry portal → project → **Tracing** → connect an Application Insights resource (create it in the portal if needed; Phase 13 uses it too). Each agent run then shows its input, output, tokens and latency.

## 7. Orchestrator uses it (checkpoint)
With `REPORT_VALIDATOR_BACKEND=foundry` and `USE_LLM=true`, run a scan as in Phase 8:
```powershell
.\.venv\Scripts\python.exe -m uvicorn services.orchestrator.app:app --port 8000
```
`POST /scans {"repo_url": "local:seeded_repo"}` with header `X-User`. Then check:
- `GET /scans/{id}` shows `report_status=approved`.
- Foundry → Tracing shows one run of `codeguardian-report-validator` per judged finding (≤ `MAX_REPORT_JUDGEMENTS`).
