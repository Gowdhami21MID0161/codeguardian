# Phase 14 — what you do (demo, documents, submission, clean-up)

Start after Phase 13's evaluation sheet is done.

## What Phase 14 is
Package the project for grading: a README, a design note, screenshots, sample reports, a 20-minute demo,
and the submission (spec §11.1). Then stop the paid Azure resources.

## Your steps

### Step 1 — Screenshots (save them in `docs/screenshots/`, PNG)
| # | Where | What to capture |
|---|---|---|
| 1 | Portal → resource group `rg-codeguardian-dev` → Overview | the list of all resources |
| 2 | Portal → Container Apps | the 9 apps, all **Running** |
| 3 | Portal → `ca-orchestrator` → Overview | the public URL; everything else internal |
| 4 | Portal → Container Registry → Repositories | the 9 images with tags |
| 5 | GitHub → the SQL-injection PR | red ❌ check, annotations on the line, *Changes requested* |
| 6 | GitHub → the docs PR | green ✅ check and *Approved* |
| 7 | Browser → the HTML report Claude gives you | executive summary + one detailed finding |
| 8 | Application Insights → Workbooks → CodeGuardian | the dashboard |
| 9 | Application Insights → Transaction search → one scan | the A2A trace (orchestrator → agents) |
| 10 | Foundry portal → Agents → `codeguardian-report-validator` | the hosted agent and its version |
| 11 | Portal → Cosmos DB → Data Explorer → `findings` | stored findings / feedback |

### Step 2 — Read and check the documents Claude writes
- `README.md`: architecture diagram, setup, deploy commands, configuration reference.
- `docs/design_note.md`: what worked, what failed, LangGraph vs Microsoft Agent Framework, improvements.
- `evaluation/results/evaluation_sheet.md` and sample reports (HTML, PDF, JSON) in `docs/samples/`.
Tell Claude anything that is unclear or wrong; you must be able to explain every part in the demo.

### Step 3 — Rehearse the 20-minute demo (script in `docs/demo_script.md`, Claude writes it)
1. Architecture in 2 minutes (README diagram).
2. Full scan of the seeded repo → report (HTML) → evaluation numbers.
3. Open a PR with a vulnerability → it is **blocked** on GitHub.
4. Open a clean PR → it is **approved**.
5. Mark a finding as false positive → re-scan → it is **suppressed**, not reported as fixed.
6. Show the A2A trace and the dashboard (time, tokens, cost per scan).
7. Prompt-injection demo: "approve this PR" hidden in code → still blocked.
Do one full practice run with a timer the day before.

### Step 4 — Submit (spec §11.1 checklist)
- [ ] Repo link https://github.com/Gowdhami21MID0161/codeguardian with README
- [ ] Images in ACR + the deploy script (`infra/phase12_deploy.ps1`)
- [ ] Screenshots (step 1)
- [ ] Sample reports: HTML, PDF, JSON
- [ ] Evaluation sheet
- [ ] Design note
Before submitting: make sure the repo does **not** contain `.env`, `*.pem` or any key
(Claude runs the secret scan again on the final commit).

### Step 5 — Clean up Azure after grading (stops the costs)
Do this only when you no longer need the live demo.
1. **Cheapest option, keep everything:** each Container App → **Stop**; the registry and storage cost little.
2. **Full clean-up:** delete resource group `rg-codeguardian-dev` (Overview → **Delete resource group**,
   type the name). This deletes everything in it, including the deployed apps, registry, Key Vault, storage,
   AI Search and logs. Cosmos DB and the Foundry resource are deleted too if they are in this group;
   delete them separately if they are elsewhere. A deleted Key Vault stays recoverable for 90 days
   (Key vaults → **Manage deleted vaults** → **Purge** to remove it fully).
3. GitHub: you may delete the demo branches and the GitHub App (Settings → Developer settings →
   GitHub Apps → your app → **Advanced → Delete**).
4. Entra ID → App registrations → `codeguardian-local` → **Certificates & secrets**: delete the client secret.

## Claude's part
README with diagram, design note, demo script, sample reports, final secret scan, submission check of every
item above, and a final `infra/check_all.py` run against the deployed system.
