# Phase 12 — what you create in the Azure portal

Everything here is done by you in the portal (https://portal.azure.com). Use resource group
`rg-codeguardian-dev` and region **Central India** for everything. Names below are suggestions; if a name
is taken, add a digit and tell Claude the name you used.

Before you start: Phase 11's service principal (`codeguardian-local`) must exist. Phase 12 reuses it so the
deploy script can log in with `az login --service-principal` (no interactive `az login` needed).

## Step 1 — Container Registry (stores the Docker images)
1. Search **Container registries** → **Create**.
2. Resource group `rg-codeguardian-dev`, name `acrcodeguardgowdhami` (letters and digits only), location
   Central India, pricing plan **Basic**.
3. **Review + create** → **Create**.

## Step 2 — Log Analytics workspace (stores the logs)
1. Search **Log Analytics workspaces** → **Create**.
2. Resource group `rg-codeguardian-dev`, name `log-codeguard-gowdhami`, region Central India → **Create**.

## Step 3 — Container Apps environment (where the 9 containers run)
1. Search **Container Apps Environments** → **Create**.
2. Resource group `rg-codeguardian-dev`, name `cae-codeguard-gowdhami`, region Central India,
   environment type **Consumption only**, zone redundancy **Disabled**.
3. **Monitoring** tab → Logs destination **Azure Log Analytics** → workspace `log-codeguard-gowdhami`.
4. **Networking** tab → leave the defaults (public network access on; only the orchestrator gets external
   ingress, the script makes every other app internal).
5. **Review + create** → **Create**.

## Step 4 — Managed identity (the containers' Azure login, no passwords)
1. Search **Managed Identities** → **Create**.
2. Resource group `rg-codeguardian-dev`, region Central India, name `id-codeguard` → **Create**.
3. Open it → **Overview** → copy the **Client ID** (needed in step 9).

## Step 5 — Storage account (shared scan workspace + reports)
1. Search **Storage accounts** → **Create**.
2. Resource group `rg-codeguardian-dev`, name `stcodeguardgowdhami`, region Central India,
   performance **Standard**, redundancy **LRS** → **Review + create** → **Create**.
3. Open it → **Data storage → File shares** → **+ File share**: create `work`, then `reports`
   (tier Transaction optimized).
4. **Data storage → Containers** → **+ Container** → name `reports`, access level **Private**.
5. **Security + networking → Access keys** → keep this page open for step 6.

Then connect the file shares to the environment:

6. Open `cae-codeguard-gowdhami` → **Settings → Azure Files** → **Add**, twice:

   | Name | Storage account name | Storage account key | File share | Access mode |
   |---|---|---|---|---|
   | `work` | `stcodeguardgowdhami` | key1 from step 5 | `work` | Read/Write |
   | `reports` | `stcodeguardgowdhami` | key1 from step 5 | `reports` | Read/Write |

   (The repo-mcp container writes the cloned repo to `work`; analysis-mcp mounts it read-only.)

## Step 6 — Key Vault (secrets the containers need)
1. Search **Key vaults** → **Create**. Resource group `rg-codeguardian-dev`, name `kv-codeguard-gowdhami`,
   region Central India, pricing **Standard**. **Access configuration** tab → **Azure role-based access
   control**. **Create**.
2. Give **yourself** permission to add secrets: the vault → **Access control (IAM)** → **Add role
   assignment** → role **Key Vault Secrets Officer** → members: your own user → **Review + assign**.
3. The vault → **Objects → Secrets** → **Generate/Import**, three secrets:

   | Secret name | Value |
   |---|---|
   | `a2a-auth-secret` | a random value: run the command below and paste the output |
   | `webhook-secret` | the value after `WEBHOOK_SECRET=` in `.env` (line 67) (same as in the GitHub App) |
   | `github-app-key` | the whole text of `infra\github-app.pem`, including the BEGIN/END lines |

   ```powershell
   $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
   ```

## Step 7 — Roles for the managed identity `id-codeguard`
For each row: open the resource → **Access control (IAM)** → **Add role assignment** → pick the role →
**Members** → **Managed identity** → **Select members** → `id-codeguard` → **Review + assign**.

| Resource | Role | Why |
|---|---|---|
| `acrcodeguardgowdhami` | **AcrPull** | pull the images |
| `kv-codeguard-gowdhami` | **Key Vault Secrets User** | read the 3 secrets |
| `gowdhami-foundary` | **Cognitive Services OpenAI User** | call gpt-4.1-mini and embeddings |
| `gowdhami-foundary` | **Azure AI User** | call the Foundry report-validator agent |
| `srch-codeguard-gowdhami` | **Search Index Data Reader** | RAG queries |
| `stcodeguardgowdhami` | **Storage Blob Data Contributor** | write reports |

Also on `srch-codeguard-gowdhami` → **Settings → Keys** → API access control: **Both** (role-based + keys),
so the identity's role is accepted.

Cosmos DB data roles cannot be given in the portal; the deploy script assigns
*Cosmos DB Built-in Data Contributor* to `id-codeguard` itself.

## Step 8 — Roles for the service principal `codeguardian-local` (so the script can deploy)
Same IAM steps, but **Members** → **User, group, or service principal** → `codeguardian-local`:

| Scope | Role |
|---|---|
| resource group `rg-codeguardian-dev` | **Contributor** |
| Cosmos DB account `cosmosdb-gowdhami` (if it is in another resource group) | **Contributor** (lets the script add the Cosmos data role) |

## Step 9 — Fill `.env` (Phase 12 section)
```
ACR_NAME=acrcodeguardgowdhami
CONTAINERAPPS_ENV=cae-codeguard-gowdhami
IDENTITY_CLIENT_ID=<client id from step 4>
KEYVAULT_URL=https://kv-codeguard-gowdhami.vault.azure.net/
BLOB_ACCOUNT_URL=https://stcodeguardgowdhami.blob.core.windows.net/
```

Then tell Claude. Claude writes and runs the deploy script (build images in ACR, create the 9 Container
Apps with internal ingress except the orchestrator, secret refs to Key Vault, scale 1–5) and gives you the
orchestrator URL.

## Step 10 — After deploy: point GitHub at Azure
GitHub → your App → **General** → **Webhook URL** =
`https://<orchestrator URL Claude gives you>/webhooks/github` → **Save changes**.
Then push a commit to a pull request: the deployed CodeGuardian scans it and posts the check + review.

Rough cost while it runs: Container Registry Basic ~₹420/month, storage and Key Vault a few rupees,
Container Apps and Log Analytics low for a demo. Stop/delete them after Phase 14.
