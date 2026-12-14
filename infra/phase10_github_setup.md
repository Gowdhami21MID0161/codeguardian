# Phase 10 — GitHub App, demo repository, checkpoint

Everything here is done by you in the GitHub web UI (plus a few local commands). Nothing is created by script.

## 1. Demo repository (yours, so you have permission to scan it)

Create an empty repository, e.g. `codeguardian-demo` (private is fine). Then, from the project folder:

```powershell
$demo = "$env:USERPROFILE\codeguardian-demo"
Copy-Item -Recurse evaluation\seeded_repo $demo
cd $demo
Move-Item app\db\users.py $env:TEMP\users.py          # main starts WITHOUT the SQL injection module
git init -b main; git add .; git commit -m "Demo app"
git remote add origin https://github.com/<you>/codeguardian-demo.git
git push -u origin main

git switch -c add-user-search                          # PR 1: adds the seeded SQL injection
Move-Item $env:TEMP\users.py app\db\users.py
git add .; git commit -m "Add user search"; git push -u origin add-user-search

git switch main; git switch -c docs-typo               # PR 2: documentation only
Add-Content README.md "`nSee CONTRIBUTING for details."
git commit -am "Docs: contributing note"; git push -u origin docs-typo
```

Open both pull requests in GitHub (base `main`). Note their numbers.

## 2. GitHub App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**

| Field | Value |
|---|---|
| Name | `CodeGuardian AI <your-handle>` (must be unique on GitHub) |
| Homepage URL | any, e.g. your repo URL |
| Webhook → Active | on |
| Webhook URL | your smee channel (step 4), or leave a placeholder for now |
| Webhook secret | a random value (command below the table) |
| Repository permissions | **Checks: Read & write**, **Pull requests: Read & write**, **Contents: Read-only**, Metadata: Read-only |
| Subscribe to events | **Pull request** |
| Where can it be installed | Only on this account |

Webhook secret (cryptographically random):

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

After creating it:
- Note the **App ID** (top of the app page).
- **Generate a private key** → a `.pem` downloads. Move it to `infra\github-app.pem` (`*.pem` is gitignored).
- **Install App** → *Only select repositories* → `codeguardian-demo`. The URL then ends in
  `/installations/<number>`: that number is the **installation ID**.

## 3. `.env` (gitignored; never commit these)

```
GITHUB_APP_ID=<app id>
GITHUB_INSTALLATION_ID=<installation id>
GITHUB_PRIVATE_KEY_PATH=infra/github-app.pem
WEBHOOK_SECRET=<the webhook secret from step 2>
REPO_ALLOWED_OWNERS=<your GitHub user name>
```

## 4. Run and check

```powershell
$env:USE_LLM="false"; .\.venv\Scripts\python.exe -m uvicorn services.orchestrator.app:app --port 8000
```

In a second terminal:

```powershell
.\.venv\Scripts\python.exe infra\phase10_check.py --owner <you> --repo codeguardian-demo --sqli-pr <n1> --docs-pr <n2>
```

Then open the two PRs: PR 1 shows the **CodeGuardian AI** check failed with annotations on
`app/db/users.py` and a *Changes requested* review; PR 2 shows a green check and an approval.

**Real webhooks** (GitHub cannot reach localhost): create a channel at https://smee.io, put its URL in
the App's Webhook URL, then run `npx smee-client --url https://smee.io/<channel> --target http://127.0.0.1:8000/webhooks/github`.
Pushing a new commit to a PR then starts a scan by itself.

## 5. Branch protection

Repository → Settings → Branches → **Add rule** for `main`: *Require status checks to pass* → select
**CodeGuardian AI** (it appears after the first run). Optionally *Require a pull request review*.
A blocked or failed scan then prevents merging; a reviewer override (`POST /scans/{id}/override`)
turns the check green and is stored with user, reason and time.
