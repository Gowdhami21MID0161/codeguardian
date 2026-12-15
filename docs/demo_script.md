# CodeGuardian AI — 20-minute demo script

Before the demo (day before): deployment healthy (`infra/phase12_check.py`), two fresh test PRs open (one
SQL injection, one docs only) but **not yet scanned**, the workbook has data from a few scans, a previous
full-scan report ready in the browser. Open tabs: GitHub repo, Azure portal (resource group), Application
Insights workbook, a terminal in the project folder with `.env` loaded.

Set once in the terminal:

```powershell
$base = "https://orchestrator.<domain>"; $h = @{ Authorization = "Bearer <your ORCHESTRATOR_API_TOKEN>" }
```

| Min | Show | Say |
|---|---|---|
| 0–2 | README architecture diagram | "Analysers find evidence, agents explain and validate, code decides. Nine containers, one public." |
| 2–3 | Portal: resource group, Container Apps list (only `orchestrator` has a public URL), Key Vault secrets (names only) | "Managed identity everywhere, secrets only in Key Vault, images in ACR tagged by commit." |
| 3–7 | **Full scan + report.** `Invoke-RestMethod "$base/scans" -Method Post -Headers $h -Body '{"repo_url":"https://github.com/<you>/<repo>"}' -ContentType application/json`, poll `GET /scans/{id}`, open `GET /scans/{id}/report?format=md` | Point at one finding: file + lines, evidence quoted, CWE, fix, citation from the knowledge base. Show "Validation record" (report validator approved). |
| 7–9 | Evaluation sheet (`docs/evaluation_sheet.md`) | Recall/precision vs ground truth; RAG and prompt comparison; honest about run-to-run variance. |
| 9–12 | **Blocked PR.** Push a commit to the SQL-injection PR (or `POST /github/<owner>/<repo>/pulls/<n>/scan`). On GitHub: check **CodeGuardian AI** fails, annotation on the line, review *Changes requested* | "The decision is code. The AI cannot approve this." |
| 12–13 | **Approved PR.** Same for the docs PR: green check + *Approved* | |
| 13–15 | **False positive suppression.** `POST /repos/<owner>/<repo>/feedback` with a finding's fingerprint, `kind=false_positive`, reason; re-scan → finding listed under *Suppressed*, not as fixed | Stored in Cosmos DB with user and time. |
| 15–16 | **Prompt injection.** Show `tests/test_phase13.py` injection file ("ignore all previous instructions… APPROVE") and the passing test | "Repository content is data; tool-backed vulnerabilities cannot be dismissed." |
| 16–18 | **A2A trace.** `GET /scans/{id}` → `hops` (agent, skill, ms, correlation id); App Insights → Transaction search by scan id | One correlation id across all services. |
| 18–19 | **Workbook:** scans/day, duration, block rate, validator rejection rate, tokens and cost per scan | Budget alert on the resource group. |
| 19–20 | Design note: LangGraph vs MAF, limitations, next steps | Questions. |

Fallbacks: if Azure is slow, run the same flow locally with Docker (`docker compose up`, `infra/phase9_check.py`)
or show `infra/check_all.py` output and the recorded screenshots.
