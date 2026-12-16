# =====================================================================
#  CodeGuardian AI - Phase 12/13: create the Azure resources for the Container Apps deployment
#  Run from the codeguardian-ai folder after `az login`:   .\infra\phase12_resources.ps1
#
#  Works with only *Contributor* on a (shared) resource group: no Azure role assignments are made.
#   - Key Vault uses access policies (identity: get/list secrets; you: manage secrets).
#   - The registry is pulled with its admin credential, stored in Key Vault (acr-password).
#   - Azure OpenAI / AI Search / Blob are reached with keys stored in Key Vault; Cosmos DB uses the
#     identity through a Cosmos data-plane role (allowed for Contributor).
#  Every name carries the suffix, so other people's resources in the same group are never touched.
#  Idempotent: existing resources are reused. Prints the .env lines to add at the end (no secrets).
# =====================================================================
param(
    [string]$RG       = "Azure",
    [string]$Location = "westus",
    [string]$Suffix   = "gowdhami",
    [string]$CosmosName = "cosmosdb-gowdhami"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

function Invoke-Az {
    # plain $args (no param block): an advanced function would take "-o" for -OutVariable
    $azArgs = $args
    $ErrorActionPreference = "Continue"   # warnings on stderr are not failures; the exit code decides
    $out = & az @azArgs --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "az $($azArgs -join ' ') FAILED" }
    return $out
}
function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Test-Az {
    $azArgs = $args
    $ErrorActionPreference = "Continue"   # "not found" on stderr is an answer here, not a failure
    & az @azArgs -o none 2>$null | Out-Null; return ($LASTEXITCODE -eq 0) }

$ACR = "acrcg$Suffix"; $ST = "stcg$Suffix"; $KV = "kv-cg-$Suffix"; $ID = "id-cg-$Suffix"
$LOG = "log-cg-$Suffix"; $APPI = "appi-cg-$Suffix"; $CAE = "cae-cg-$Suffix"

Write-Step "Identity $ID"
if (-not (Test-Az identity show -g $RG -n $ID)) { Invoke-Az identity create -g $RG -n $ID -l $Location -o none }
$idPrincipal = Invoke-Az identity show -g $RG -n $ID --query principalId -o tsv
$idClient = Invoke-Az identity show -g $RG -n $ID --query clientId -o tsv

Write-Step "Container registry $ACR"
if (-not (Test-Az acr show -g $RG -n $ACR)) { Invoke-Az acr create -g $RG -n $ACR -l $Location --sku Basic --admin-enabled true -o none }
Invoke-Az acr update -n $ACR --admin-enabled true -o none

Write-Step "Storage $ST (reports container + 'work' file share)"
if (-not (Test-Az storage account show -g $RG -n $ST)) {
    Invoke-Az storage account create -g $RG -n $ST -l $Location --sku Standard_LRS --kind StorageV2 `
        --min-tls-version TLS1_2 --allow-blob-public-access false -o none
}
$stKey = Invoke-Az storage account keys list -g $RG -n $ST --query "[0].value" -o tsv
Invoke-Az storage container create --account-name $ST --account-key $stKey -n reports -o none
Invoke-Az storage share-rm create -g $RG --storage-account $ST -n work --quota 20 -o none

Write-Step "Key Vault $KV (access policies)"
if (-not (Test-Az keyvault show -g $RG -n $KV)) {
    Invoke-Az keyvault create -g $RG -n $KV -l $Location --enable-rbac-authorization false -o none
}
$me = Invoke-Az ad signed-in-user show --query id -o tsv
Invoke-Az keyvault set-policy -n $KV --object-id $me --secret-permissions get list set delete -o none
Invoke-Az keyvault set-policy -n $KV --object-id $idPrincipal --secret-permissions get list -o none

Write-Step "Log Analytics + Application Insights"
if (-not (Test-Az monitor log-analytics workspace show -g $RG -n $LOG)) {
    Invoke-Az monitor log-analytics workspace create -g $RG -n $LOG -l $Location -o none
}
$lawId = Invoke-Az monitor log-analytics workspace show -g $RG -n $LOG --query customerId -o tsv
$lawKey = Invoke-Az monitor log-analytics workspace get-shared-keys -g $RG -n $LOG --query primarySharedKey -o tsv
$lawRes = Invoke-Az monitor log-analytics workspace show -g $RG -n $LOG --query id -o tsv
& az extension add -n application-insights --only-show-errors 2>$null
if (-not (Test-Az monitor app-insights component show -g $RG -a $APPI)) {
    Invoke-Az monitor app-insights component create -g $RG -a $APPI -l $Location --workspace $lawRes -o none
}

Write-Step "Container Apps environment $CAE"
& az extension add -n containerapp --upgrade --only-show-errors 2>$null
if (-not (Test-Az containerapp env show -g $RG -n $CAE)) {
    Invoke-Az containerapp env create -g $RG -n $CAE -l $Location `
        --logs-workspace-id $lawId --logs-workspace-key $lawKey -o none
}
foreach ($pair in @(@("work", "ReadWrite"), @("work-ro", "ReadOnly"))) {
    Invoke-Az containerapp env storage set -g $RG -n $CAE --storage-name $pair[0] --azure-file-account-name $ST `
        --azure-file-account-key $stKey --azure-file-share-name work --access-mode $pair[1] -o none
}

Write-Step "Cosmos DB data role for $ID"
$cosmosRG = Invoke-Az cosmosdb list --query "[?name=='$CosmosName'].resourceGroup | [0]" -o tsv
$cosmosId = Invoke-Az cosmosdb show -g $cosmosRG -n $CosmosName --query id -o tsv
$have = Invoke-Az cosmosdb sql role assignment list -g $cosmosRG -a $CosmosName --query "[?principalId=='$idPrincipal'] | length(@)" -o tsv
if ($have -eq "0") {
    Invoke-Az cosmosdb sql role assignment create -g $cosmosRG -a $CosmosName --principal-id $idPrincipal `
        --role-definition-id 00000000-0000-0000-0000-000000000002 --scope $cosmosId -o none
}

Write-Step "Done - add these lines to .env (no secrets)"
$domain = Invoke-Az containerapp env show -g $RG -n $CAE --query properties.defaultDomain -o tsv
Write-Host "RESOURCE_GROUP=$RG"
Write-Host "LOCATION=$Location"
Write-Host "ACR_NAME=$ACR"
Write-Host "CONTAINERAPPS_ENV=$CAE"
Write-Host "KEYVAULT_URL=https://$KV.vault.azure.net/"
Write-Host "IDENTITY_NAME=$ID"
Write-Host "IDENTITY_CLIENT_ID=$idClient"
Write-Host "BLOB_ACCOUNT_URL=https://$ST.blob.core.windows.net/"
Write-Host "APPINSIGHTS_NAME=$APPI"
Write-Host "CAE_DOMAIN=$domain"
