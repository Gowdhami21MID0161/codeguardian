# =====================================================================
#  CodeGuardian AI - Phase 12: build the 9 images in ACR and deploy them to Azure Container Apps
#  Run from the codeguardian-ai folder:   .\infra\phase12_deploy.ps1
#
#  Prerequisites (portal, see infra\phase12_azure_setup.md): registry, Container Apps environment with
#  Azure Files storages "work" (Read/Write) and "work-ro" (Read only), identity id-codeguard with its
#  roles, Key Vault with secrets a2a-auth-secret + webhook-secret (+ github-app-key), .env Phase 12 keys,
#  and the service principal (AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET) with Contributor.
#
#  Idempotent: creates missing apps, updates existing ones; images are tagged with the git commit.
#  No secret is written to disk or to the app definitions: Container Apps reads them from Key Vault.
# =====================================================================
param(
    [string]$RG             = "rg-codeguardian-dev",
    [string]$Identity       = "id-codeguard",
    [string]$CosmosName     = "cosmosdb-gowdhami",
    [string]$CosmosRG       = "",          # default: same resource group as the Cosmos account
    [string]$Tag            = "",          # default: git short commit
    [switch]$SkipBuild,                    # reuse images already in ACR with this tag
    [switch]$Foundry                       # REPORT_VALIDATOR_BACKEND=foundry (Phase 11 agent)
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"

function Invoke-Az {
    # Runs an az command and stops the script if it fails
    param([Parameter(ValueFromRemainingArguments = $true)] $azArgs)
    $out = & az @azArgs
    if ($LASTEXITCODE -ne 0) { throw "az $($azArgs -join ' ') FAILED" }
    return $out
}
function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Get-Setting($name) {
    $v = & $py -c "from common.config import get_settings as g; v = getattr(g(), '$name'); print('' if v is None else (v.get_secret_value() if hasattr(v, 'get_secret_value') else v))"
    if ($LASTEXITCODE -ne 0) { throw "could not read setting $name" }
    return "$v".Trim()
}

# ---------- 0. Settings ------------------------------------------------
Write-Step "Settings"
$ACR = Get-Setting "acr_name"; $CAE = Get-Setting "containerapps_env"; $KV_URL = Get-Setting "keyvault_url"
foreach ($pair in @(@("ACR_NAME", $ACR), @("CONTAINERAPPS_ENV", $CAE), @("KEYVAULT_URL", $KV_URL),
                    @("IDENTITY_CLIENT_ID", (Get-Setting "identity_client_id")),
                    @("BLOB_ACCOUNT_URL", (Get-Setting "blob_account_url")))) {
    if (-not $pair[1]) { throw "$($pair[0]) is empty in .env (see infra\phase12_azure_setup.md step 9)" }
}
$KV = ([uri]$KV_URL).Host.Split(".")[0]
if (-not $Tag) { $Tag = (git rev-parse --short HEAD).Trim() }
if (git status --porcelain) { Write-Host "Note: uncommitted changes are included in the build context." -ForegroundColor Yellow }
Write-Host "Registry $ACR  Environment $CAE  Key Vault $KV  Tag $Tag" -ForegroundColor Yellow

# ---------- 1. Azure login (service principal; no interactive az login on this machine) ----------
Write-Step "Azure login"
& az account show -o none 2>$null
if ($LASTEXITCODE -ne 0) {
    $tenant = Get-Setting "azure_tenant_id"; $client = Get-Setting "azure_client_id"
    if (-not $tenant -or -not $client) { throw "Set AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET in .env" }
    $env:AZURE_SP_SECRET = Get-Setting "azure_client_secret"
    & az login --service-principal --username $client --tenant $tenant --password $env:AZURE_SP_SECRET -o none
    Remove-Item Env:\AZURE_SP_SECRET
    if ($LASTEXITCODE -ne 0) { throw "service principal login failed" }
}
Invoke-Az extension add --name containerapp --upgrade --only-show-errors | Out-Null

# ---------- 2. Look up the resources created in the portal -------------
Write-Step "Resources"
$envId     = (Invoke-Az containerapp env show -n $CAE -g $RG --query id -o tsv).Trim()
$domain    = (Invoke-Az containerapp env show -n $CAE -g $RG --query properties.defaultDomain -o tsv).Trim()
$idId      = (Invoke-Az identity show -n $Identity -g $RG --query id -o tsv).Trim()
$idPrinc   = (Invoke-Az identity show -n $Identity -g $RG --query principalId -o tsv).Trim()
$acrServer = (Invoke-Az acr show -n $ACR --query loginServer -o tsv).Trim()
foreach ($s in @("work", "work-ro")) {
    & az containerapp env storage show -n $CAE -g $RG --storage-name $s -o none 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Environment storage '$s' is missing (phase12_azure_setup.md step 5)" }
}
$secretNames = (Invoke-Az keyvault secret list --vault-name $KV --query "[].name" -o tsv) -join ","
Write-Host "Key Vault secrets present: $secretNames"
$publicUrl = "https://orchestrator.$domain"

# ---------- 3. Cosmos DB data role for the identity (cannot be set in the portal) ----------
Write-Step "Cosmos DB data role for $Identity"
if (-not $CosmosRG) {
    $CosmosRG = (Invoke-Az resource list --resource-type Microsoft.DocumentDB/databaseAccounts --name $CosmosName --query "[0].resourceGroup" -o tsv).Trim()
}
$contributor = "00000000-0000-0000-0000-000000000002"  # Cosmos DB Built-in Data Contributor
$has = Invoke-Az cosmosdb sql role assignment list -a $CosmosName -g $CosmosRG --query "[?principalId=='$idPrinc' && ends_with(roleDefinitionId, '$contributor')] | length(@)" -o tsv
if ([int]$has -eq 0) {
    Invoke-Az cosmosdb sql role assignment create -a $CosmosName -g $CosmosRG --scope "/" --principal-id $idPrinc --role-definition-id $contributor -o none
    Write-Host "assigned"
} else { Write-Host "already assigned" }

# ---------- 4. Build images in ACR (cloud build, tagged with the commit) ----------
$apps = & $py infra\aca_apps.py --environment-id x --identity-id x --acr-server x --tag x --public-base-url x --list
if (-not $SkipBuild) {
    foreach ($line in $apps) {
        $name, $dockerfile = $line -split " "
        Write-Step "Build $name"
        Invoke-Az acr build --registry $ACR --image "codeguardian/${name}:$Tag" --file $dockerfile . --only-show-errors | Out-Null
    }
}

# ---------- 5. App definitions (Key Vault references only) ----------
Write-Step "App definitions"
if ($Foundry) { $env:REPORT_VALIDATOR_BACKEND = "foundry" }
& $py infra\aca_apps.py --environment-id $envId --identity-id $idId --acr-server $acrServer --tag $Tag `
    --public-base-url $publicUrl --secrets $secretNames
if ($LASTEXITCODE -ne 0) { throw "generating app definitions failed" }

# ---------- 6. Create or update each app (tools first, orchestrator last) ----------
foreach ($line in $apps) {
    $name = ($line -split " ")[0]
    $yaml = Join-Path $root ".work\aca\$name.yaml"
    Write-Step "Deploy $name"
    & az containerapp show -n $name -g $RG -o none 2>$null
    if ($LASTEXITCODE -eq 0) { Invoke-Az containerapp update -n $name -g $RG --yaml $yaml -o none --only-show-errors }
    else { Invoke-Az containerapp create -n $name -g $RG --yaml $yaml -o none --only-show-errors }
}

# ---------- 7. Check ----------
Write-Step "Health"
$ok = $false
foreach ($i in 1..30) {
    try { $r = Invoke-WebRequest "$publicUrl/health" -UseBasicParsing -TimeoutSec 10; if ($r.StatusCode -eq 200) { $ok = $true; break } }
    catch { Start-Sleep -Seconds 10 }
}
if (-not $ok) { throw "orchestrator did not become healthy: az containerapp logs show -n orchestrator -g $RG" }
Write-Host "Orchestrator: $publicUrl  (healthy)" -ForegroundColor Green
Write-Host "GitHub App webhook URL: $publicUrl/webhooks/github" -ForegroundColor Green
Write-Host "Check: .\.venv\Scripts\python.exe infra\phase12_check.py --url $publicUrl" -ForegroundColor Green
