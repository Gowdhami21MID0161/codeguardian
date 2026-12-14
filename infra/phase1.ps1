# =====================================================================
#  CodeGuardian AI - Phase 1: Azure Foundation
#  Run from the codeguardian-ai folder:   .\infra\phase1.ps1
#
#  Reuses anything that already exists and creates only what is missing.
#  If you created Azure OpenAI / Foundry or Cosmos DB yourself in the portal, pass their names:
#    .\infra\phase1.ps1 -AoaiName my-foundry -CosmosName my-cosmos `
#                       -ChatDeployment gpt-4.1-mini -EmbedDeployment text-embedding-3-small
#  Safe to re-run: the random suffix for new names is saved in infra\phase1.suffix.
# =====================================================================
param(
    [string]$RG              = "rg-codeguardian-dev",
    [string]$LOC             = "centralindia",
    [string]$AoaiName        = "",                       # existing Azure OpenAI / Foundry (AIServices) resource
    [string]$CosmosName      = "",                       # existing Cosmos DB account (NoSQL)
    [string]$ChatDeployment  = "chat",                   # deployment NAME (existing or to create)
    [string]$EmbedDeployment = "embed",
    [string]$ChatModel       = "gpt-4.1-mini",           # used only if the chat deployment must be created
    [string]$EmbedModel      = "text-embedding-3-small",
    [string]$ModelSku        = "GlobalStandard",         # try "Standard" if GlobalStandard fails
    [int]$Capacity           = 30                        # thousands of tokens per minute
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Invoke-Az {
    # Runs an az command and stops the script if it fails
    param([Parameter(ValueFromRemainingArguments = $true)] $azArgs)
    $out = & az @azArgs
    if ($LASTEXITCODE -ne 0) { throw "az $($azArgs -join ' ') FAILED" }
    return $out
}
function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }

function Find-Resource($type, $name) {
    # Returns the resource id anywhere in the subscription, or $null
    $id = & az resource list --resource-type $type --name $name --query "[0].id" -o tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $id) { return $null }
    return $id.Trim()
}
function Get-RgFromId($id) { return ($id -split "/")[4] }

# ---------- 0. Names --------------------------------------------------
$sufFile = Join-Path $here "phase1.suffix"
if (Test-Path $sufFile) { $SUF = (Get-Content $sufFile).Trim() }
else { $SUF = Get-Random -Minimum 1000 -Maximum 9999; Set-Content $sufFile $SUF }

$ACR      = "acrcodeguard$SUF"
$LAW      = "law-codeguardian"
$CAE      = "cae-codeguardian"
$AOAI     = if ($AoaiName)   { $AoaiName }   else { "aoai-codeguard$SUF" }
$COSMOS   = if ($CosmosName) { $CosmosName } else { "cosmos-codeguard$SUF" }
$SEARCH   = "srch-codeguard$SUF"
$STORAGE  = "stcodeguard$SUF"
$KV       = "kv-codeguard$SUF"
$IDENTITY = "id-codeguard"
Write-Host "Suffix: $SUF   Region: $LOC   Resource group: $RG" -ForegroundColor Yellow

# ---------- 0b. Prerequisites -----------------------------------------
Write-Step "Checking login and registering providers"
$me = Invoke-Az account show --query "user.name" -o tsv
Write-Host "Logged in as $me"
Invoke-Az extension add --name containerapp --upgrade --only-show-errors | Out-Null
foreach ($p in "Microsoft.App","Microsoft.OperationalInsights","Microsoft.ContainerRegistry",
               "Microsoft.CognitiveServices","Microsoft.Search","Microsoft.DocumentDB",
               "Microsoft.Storage","Microsoft.KeyVault","Microsoft.ManagedIdentity") {
    Invoke-Az provider register -n $p | Out-Null
}

# ---------- 1. Resource group -----------------------------------------
Write-Step "1. Resource group"
Invoke-Az group create -n $RG -l $LOC -o none

# ---------- 2. ACR, Log Analytics, Container Apps env -----------------
Write-Step "2a. Container Registry"
if (Find-Resource "Microsoft.ContainerRegistry/registries" $ACR) { Write-Host "  exists: $ACR" }
else { Invoke-Az acr create -g $RG -n $ACR --sku Basic -o none }

Write-Step "2b. Log Analytics workspace"
if (Find-Resource "Microsoft.OperationalInsights/workspaces" $LAW) { Write-Host "  exists: $LAW" }
else { Invoke-Az monitor log-analytics workspace create -g $RG -n $LAW -l $LOC -o none }

Write-Step "2c. Container Apps environment (takes a few minutes)"
if (Find-Resource "Microsoft.App/managedEnvironments" $CAE) { Write-Host "  exists: $CAE" }
else {
    $lawId  = Invoke-Az monitor log-analytics workspace show -g $RG -n $LAW --query customerId -o tsv
    $lawKey = Invoke-Az monitor log-analytics workspace get-shared-keys -g $RG -n $LAW --query primarySharedKey -o tsv
    Invoke-Az containerapp env create -g $RG -n $CAE -l $LOC `
        --logs-workspace-id $lawId --logs-workspace-key $lawKey -o none
}

# ---------- 3. Azure OpenAI / Foundry + model deployments -------------
Write-Step "3a. Azure OpenAI / Foundry resource"
$aoaiId = Find-Resource "Microsoft.CognitiveServices/accounts" $AOAI
if ($aoaiId) { Write-Host "  exists: $AOAI (reusing)" }
elseif ($AoaiName) { throw "Cognitive Services account '$AoaiName' not found in this subscription. Check the name / az account." }
else {
    Invoke-Az cognitiveservices account create -g $RG -n $AOAI --kind OpenAI --sku S0 `
        -l $LOC --custom-domain $AOAI --yes -o none
    $aoaiId = Find-Resource "Microsoft.CognitiveServices/accounts" $AOAI
}
$AOAI_RG = Get-RgFromId $aoaiId

function Get-LatestVersion($model) {
    $v = Invoke-Az cognitiveservices account list-models -g $AOAI_RG -n $AOAI `
            --query "[?name=='$model'].version" -o tsv
    if (-not $v) {
        Write-Host "Model '$model' is not available here. Available models:" -ForegroundColor Red
        & az cognitiveservices account list-models -g $AOAI_RG -n $AOAI --query "[].{name:name,version:version}" -o table
        throw "Re-run with -ChatModel / -EmbedModel set to a name from the list above."
    }
    return ($v | Sort-Object | Select-Object -Last 1)
}
function Confirm-Deployment($depName, $model) {
    $existing = & az cognitiveservices account deployment show -g $AOAI_RG -n $AOAI `
                    --deployment-name $depName --query "properties.model.name" -o tsv 2>$null
    if ($LASTEXITCODE -eq 0 -and $existing) { Write-Host "  exists: deployment '$depName' (model $existing)"; return }
    $ver = Get-LatestVersion $model
    Write-Host "  creating deployment '$depName' = $model $ver"
    Invoke-Az cognitiveservices account deployment create -g $AOAI_RG -n $AOAI `
        --deployment-name $depName --model-name $model --model-version $ver `
        --model-format OpenAI --sku-name $ModelSku --sku-capacity $Capacity -o none
}

Write-Step "3b. Chat deployment '$ChatDeployment'"
Confirm-Deployment $ChatDeployment $ChatModel
Write-Step "3c. Embedding deployment '$EmbedDeployment'"
Confirm-Deployment $EmbedDeployment $EmbedModel

# ---------- 4. AI Search, Cosmos DB, Storage --------------------------
Write-Step "4a. Azure AI Search (Basic)"
if (Find-Resource "Microsoft.Search/searchServices" $SEARCH) { Write-Host "  exists: $SEARCH" }
else {
    Invoke-Az search service create -g $RG -n $SEARCH -l $LOC --sku basic `
        --auth-options aadOrApiKey --aad-auth-failure-mode http401WithBearerChallenge -o none
}

Write-Step "4b. Cosmos DB (NoSQL, serverless)"
$cosmosId = Find-Resource "Microsoft.DocumentDB/databaseAccounts" $COSMOS
if ($cosmosId) { Write-Host "  exists: $COSMOS (reusing)" }
elseif ($CosmosName) { throw "Cosmos DB account '$CosmosName' not found in this subscription." }
else {
    Invoke-Az cosmosdb create -g $RG -n $COSMOS --locations regionName=$LOC `
        --capabilities EnableServerless -o none
    $cosmosId = Find-Resource "Microsoft.DocumentDB/databaseAccounts" $COSMOS
}
$COSMOS_RG = Get-RgFromId $cosmosId

Write-Step "4c. Storage account"
if (Find-Resource "Microsoft.Storage/storageAccounts" $STORAGE) { Write-Host "  exists: $STORAGE" }
else {
    Invoke-Az storage account create -g $RG -n $STORAGE -l $LOC --sku Standard_LRS `
        --allow-blob-public-access false -o none
}

# ---------- 5. Key Vault, managed identity, roles ---------------------
Write-Step "5a. Key Vault (RBAC mode)"
if (Find-Resource "Microsoft.KeyVault/vaults" $KV) { Write-Host "  exists: $KV" }
else { Invoke-Az keyvault create -g $RG -n $KV -l $LOC --enable-rbac-authorization true -o none }

Write-Step "5b. User-assigned managed identity"
if (Find-Resource "Microsoft.ManagedIdentity/userAssignedIdentities" $IDENTITY) { Write-Host "  exists: $IDENTITY" }
else {
    Invoke-Az identity create -g $RG -n $IDENTITY -l $LOC -o none
    Write-Host "Waiting 30s for the identity to propagate..."
    Start-Sleep -Seconds 30
}
$idPrincipal = Invoke-Az identity show -g $RG -n $IDENTITY --query principalId -o tsv
$idResId     = Invoke-Az identity show -g $RG -n $IDENTITY --query id -o tsv
$idClientId  = Invoke-Az identity show -g $RG -n $IDENTITY --query clientId -o tsv
$myId        = Invoke-Az ad signed-in-user show --query id -o tsv

$searchId  = Invoke-Az search service show -g $RG -n $SEARCH --query id -o tsv
$storageId = Invoke-Az storage account show -g $RG -n $STORAGE --query id -o tsv
$kvId      = Invoke-Az keyvault show -g $RG -n $KV --query id -o tsv
$acrId     = Invoke-Az acr show -g $RG -n $ACR --query id -o tsv

function Grant($principal, $type, $role, $scope) {
    $exists = & az role assignment list --assignee $principal --role $role --scope $scope --query "[0].id" -o tsv
    if ($exists) { Write-Host "  already has: $role"; return }
    Invoke-Az role assignment create --assignee-object-id $principal --assignee-principal-type $type `
        --role $role --scope $scope -o none
    Write-Host "  granted: $role"
}

Write-Step "5c. Roles for the managed identity (used by the apps in Azure)"
Grant $idPrincipal ServicePrincipal "Cognitive Services OpenAI User" $aoaiId
Grant $idPrincipal ServicePrincipal "Search Index Data Contributor"  $searchId
Grant $idPrincipal ServicePrincipal "Storage Blob Data Contributor"  $storageId
Grant $idPrincipal ServicePrincipal "Key Vault Secrets User"         $kvId
Grant $idPrincipal ServicePrincipal "AcrPull"                        $acrId

Write-Step "5d. Roles for YOU (so you can develop and test from your laptop)"
Grant $myId User "Cognitive Services OpenAI User" $aoaiId
Grant $myId User "Search Index Data Contributor"  $searchId
Grant $myId User "Search Service Contributor"     $searchId
Grant $myId User "Storage Blob Data Contributor"  $storageId
Grant $myId User "Key Vault Secrets Officer"      $kvId

Write-Step "5e. Cosmos DB data role (Cosmos uses its own role system)"
# 00000000-0000-0000-0000-000000000002 = "Cosmos DB Built-in Data Contributor"
foreach ($p in @($idPrincipal, $myId)) {
    $has = & az cosmosdb sql role assignment list -g $COSMOS_RG -a $COSMOS --query "[?principalId=='$p'] | [0].id" -o tsv
    if ($has) { Write-Host "  already has Cosmos data role: $p"; continue }
    Invoke-Az cosmosdb sql role assignment create -g $COSMOS_RG -a $COSMOS --scope "/" `
        --principal-id $p --role-definition-id 00000000-0000-0000-0000-000000000002 -o none
    Write-Host "  granted Cosmos data role: $p"
}

# ---------- 6. Save the settings for later phases ---------------------
Write-Step "6. Writing infra\phase1-outputs.env (endpoints only, no secrets)"
# Foundry (AIServices) resources expose a separate OpenAI endpoint; plain OpenAI resources use properties.endpoint
$aoaiEndpoint = & az cognitiveservices account show --ids $aoaiId `
                    --query "properties.endpoints.\"OpenAI Language Model Instance API\"" -o tsv 2>$null
if (-not $aoaiEndpoint) { $aoaiEndpoint = Invoke-Az cognitiveservices account show --ids $aoaiId --query properties.endpoint -o tsv }
$cosmosEp = Invoke-Az cosmosdb show -g $COSMOS_RG -n $COSMOS --query documentEndpoint -o tsv
@"
RESOURCE_GROUP=$RG
LOCATION=$LOC
SUFFIX=$SUF
ACR_NAME=$ACR
CONTAINERAPPS_ENV=$CAE
AOAI_NAME=$AOAI
AOAI_RESOURCE_GROUP=$AOAI_RG
AOAI_ENDPOINT=$aoaiEndpoint
CHAT_DEPLOYMENT=$ChatDeployment
EMBED_DEPLOYMENT=$EmbedDeployment
AOAI_API_VERSION=2024-10-21
SEARCH_ENDPOINT=https://$SEARCH.search.windows.net
SEARCH_INDEX=security-knowledge
COSMOS_NAME=$COSMOS
COSMOS_RESOURCE_GROUP=$COSMOS_RG
COSMOS_ENDPOINT=$cosmosEp
COSMOS_DB=codeguardian
BLOB_ACCOUNT_URL=https://$STORAGE.blob.core.windows.net
REPORT_CONTAINER=reports
KEYVAULT_URL=https://$KV.vault.azure.net/
IDENTITY_ID=$idResId
IDENTITY_CLIENT_ID=$idClientId
"@ | Set-Content (Join-Path $here "phase1-outputs.env") -Encoding utf8

Write-Host "`nPHASE 1 COMPLETE. Next: run   .\.venv\Scripts\python.exe infra\test_chat.py" -ForegroundColor Green
