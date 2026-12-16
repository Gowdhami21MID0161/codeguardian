# CodeGuardian AI: demo guide (web app, GitHub PRs, explaining results)

## 1. Start the app

```powershell
$env:UPLOAD_ENABLED="true"; $env:MEMORY_BACKEND="cosmos"; $env:AGENT_TRANSPORT="local"
.\.venv\Scripts\python.exe -m uvicorn services.orchestrator.app:app --host 127.0.0.1 --port 8010
```

Open <http://127.0.0.1:8010> (it redirects to `/ui`). In the sidebar, "Signed in as" → **Name (local dev)** and type your name.
`MEMORY_BACKEND=cosmos` keeps scans in Cosmos DB, so they survive a restart (with `memory` they are lost).

The deployed copy is `https://gw-orchestrator.mangocoast-bd215f34.westus.azurecontainerapps.io/ui`: choose
**API key (Azure)** and paste `ORCHESTRATOR_API_TOKEN` from `.env`. Uploads and demo projects are off there (public endpoint);
repository and PR scans work.

## 2. The pages

| Page | What it shows |
|------|---------------|
| **Dashboard** | Scans run, how many were blocked / approved with warnings / approved, recent scans, findings by severity and by type |
| **New scan** | Four ways in: *Demo projects*, *Upload .zip*, *GitHub repository*, *Pull request* |
| **Current result** | The verdict and **why**, the **workflow** (each pipeline step with numbers and time), findings (filter, search, evidence, fix), the full report inside the app, downloads (PDF, HTML, Markdown, JSON) |
| **All scans** | Every scan started from this browser |
| **How it works** | The pipeline and the decision rules |

## 3. Where the demos come from

* **Demo projects** (8, on *New scan → Demo projects*): small made-up projects in `evaluation/samples/<name>/`, plus the seeded
  evaluation app `evaluation/seeded_repo/`. Each has a `sample.json` with the expected result. Click **Scan**, or **.zip** to download
  it and try the upload yourself. Verified results:

  | Demo | Expected | Result |
  |------|----------|--------|
  | Shop API with SQL & command injection | Blocked | ❌ 16 blocking (13 critical) |
  | Seeded demo app (32 known defects) | Blocked | ❌ 26 blocking |
  | Leaked cloud keys and passwords | Blocked | ❌ 7 blocking; every secret masked in the report |
  | Outdated libraries with known CVEs | Blocked | ❌ 4 blocking (pip-audit) |
  | Unsafe pickle, YAML and eval | Blocked | ❌ 5 blocking |
  | Weak hashing and TLS checks off | Blocked | ❌ 5-6 blocking (major) |
  | Working code with small style issues | With warnings | ⚠️ 4 minor / code smells |
  | Clean, typed utility library | Approved | ✅ no findings |

* **Demo pull requests** (12, on *New scan → Pull request*): PR #1 (blocked) and PR #3 (approved) are already open. The other 10
  are branches `eval/01-…` to `eval/10-…` pushed to `Gowdhami21MID0161/codeguardian` by `evaluation/pr_set.py create --push`
  (5 should block, 5 should approve, one of them with warnings).

## 4. Create a pull request and see Approved / Blocked on GitHub

1. *New scan → Pull request*, row e.g. "User input concatenated into an SQL query": click **① Create PR ↗**. GitHub opens the
   compare page; click **Create pull request**. Note the PR number (e.g. #5).
   Open PRs yourself (as your user): GitHub does not let an app approve a PR that the app itself opened.
2. Type the number in the row and click **② Scan**. The result page shows the workflow; in ~1 minute you get the verdict.
3. Open the PR on GitHub (link on the result page):
   * **Blocked**: the **CodeGuardian AI** check is a red ✖ ("failure") with annotations on the exact lines in *Files changed*,
     and a review **Changes requested** listing the blocking findings.
   * **Approved**: a green ✔ check and an **Approved** review (with warnings listed, if any).
4. Optional: *Settings → Branches → Branch protection* on `main`, require the **CodeGuardian AI** check. Then a blocked PR's
   *Merge* button stays disabled.

Once the GitHub App's webhook points at the deployed orchestrator (`…/webhooks/github`), step 2 happens by itself when the PR is
opened or updated.

## 5. How the decision is "predicted" for each input

Nothing is guessed by the AI alone: analysers produce evidence, the AI explains and adds findings it can quote, a second agent
validates, and a fixed policy makes the decision.

| Input | What is scanned | Result |
|-------|-----------------|--------|
| **Upload .zip** | Unpacked safely (size, file-count, path checks); **every file** | Full report + the decision the PR gate *would* make. Nothing is posted |
| **GitHub repository** | One branch cloned read-only; **every file** | Same as upload |
| **Pull request** | Only the **changed files**, plus files that import them | The real decision, posted on the PR (check + review) |

Steps (shown live in the **Workflow** panel):

1. **Prepare repository**: fetch the code into an isolated workspace (never executed). Up to 2000 files.
2. **Static analysis**: Semgrep, Bandit, Gitleaks, pip-audit, Ruff → raw results with real file/line.
3. **AI scan**: the riskiest files (by analyser hits and risky APIs) are reviewed by the AI agent with the security knowledge base
   (RAG). It can only report code it quotes; the quote is matched to the file.
4. **Validate findings**: re-checks every finding against the code; drops false positives and duplicates; can adjust severity by one step.
5. **Generate report**: summary, scope, every finding with evidence and fix, recommendations.
6. **Check report accuracy**: every path, line, quote and count is verified and secrets must be masked; a bad draft is rebuilt (max 2 times).
7. **Gate decision** (code, not the AI):
   * any validated **critical or major** vulnerability, bug or error → **Blocked**
   * only minor / info / code smells → **Approved with warnings**
   * nothing → **Approved**
   * scan failed, timed out, or report failed its check → **Blocked (fail closed)**
   * a reviewer can override a blocked PR; reason, name and time are stored.

## 6. Explaining one result (example: "Shop API with SQL & command injection")

* **Verdict:** ❌ BLOCKED, "16 serious issues must be fixed before this code can be merged (13 critical, 3 major)".
* **Workflow:** 3 files fetched → analysers found 19 raw results (14 s) → the AI reviewed the 2 riskiest files and proposed 5 findings
  (10 s) → validation confirmed 20 → report built → the accuracy check rejected the first draft (a suggested fix did not fit) and
  approved the rebuilt one → gate: 16 blocking.
* **Top reasons:** `os.system("tar … " + folder)` and `subprocess.check_output(…, shell=True)` with request data (CWE-78 command
  injection, critical); `execute(f"… '{customer}'")` (CWE-89 SQL injection, critical); `app.run(debug=True)` (remote code execution
  through the debugger, critical); an outdated Flask version (pip-audit, major).
* **Why it is trustworthy:** each finding shows the exact code at the reported lines (Findings → click a row → *Evidence*), the tool
  that found it, its CWE, and the fix. The AI-only finding ("Flask app running with debug=True and host='0.0.0.0'") is kept
  because it quotes real code and the validator confirmed it.
* **What would make it pass:** parameterised queries, `subprocess.run([...])` without a shell, debug off, Flask upgraded. Re-scan → Approved.

## 7. Earlier problems, now fixed

* "307 files exceed MAX_FILES=200": the limit counted every file in the zip and was too low for a real project. Now 2000
  (`MAX_FILES`); above that the scan still fails closed, with a clear message.
* Downloads did nothing: the old page built a temporary in-browser link that the browser pane ignored. Downloads now use short-lived
  signed links (10 minutes; a forged or expired link is refused) served as real file downloads, and the report opens inside the app.
* The GitHub repository report was rejected: Ruff/Bandit evidence on lines containing tokens was not masked, so the report validator
  refused it every time. All evidence is masked now, and a rebuild can repair a flagged secret.
