<#
.SYNOPSIS
  Start CodeGuardian AI + the whole monitoring stack on this computer with one command:
  app, Prometheus, Grafana, Alertmanager (-> Slack), node-exporter, cAdvisor, and ELK (Elasticsearch,
  Logstash, Kibana, Filebeat).

.DESCRIPTION
  Passwords live in .env.monitoring in the project folder (gitignored, never committed, never copied to
  the VM). The first run creates it with random passwords; open the file to read the Kibana password.
  Set $env:SLACK_WEBHOOK_URL before a run to save / change the Slack webhook in that file.

  Pages:  App http://127.0.0.1:8000/ui   Grafana http://127.0.0.1:3001   Prometheus http://127.0.0.1:9090
          Kibana http://127.0.0.1:5601 (user elastic)   Alerts: your Slack channel

.EXAMPLE
  .\monitoring\start.ps1            # everything
  .\monitoring\start.ps1 -NoElk     # without ELK (saves ~3 GB of memory)
  .\monitoring\start.ps1 -AI        # AI agents on (gpt-4.1-mini + RAG), keys from your gitignored .env
                                   # (each scan then costs a little Azure OpenAI money); run without -AI to switch off
  .\monitoring\start.ps1 -Stop      # stop everything (data is kept)
#>
param([switch] $NoElk, [switch] $Stop, [switch] $AI)
$ErrorActionPreference = "Continue"  # docker writes progress to stderr; exit codes are checked below
$Root = (Resolve-Path "$PSScriptRoot\..").Path
$EnvFile = Join-Path $Root ".env.monitoring"

function New-Secret([int] $Length = 32) {
    -join ((48..57) + (65..90) + (97..122) | Get-Random -Count $Length | ForEach-Object { [char]$_ })
}

function Read-EnvFile([string] $Path) {
    $values = [ordered]@{}
    if (Test-Path $Path) {
        foreach ($line in Get-Content $Path) {
            if ($line -match '^\s*([A-Z0-9_]+)=(.*)$') { $values[$Matches[1]] = $Matches[2] }
        }
    }
    return $values
}

$values = Read-EnvFile $EnvFile
$defaults = [ordered]@{
    A2A_AUTH_SECRET          = { New-Secret 40 }
    GRAFANA_ADMIN_PASSWORD   = { if ($env:GRAFANA_ADMIN_PASSWORD) { $env:GRAFANA_ADMIN_PASSWORD } else { New-Secret 20 } }
    ELASTIC_PASSWORD         = { New-Secret 20 }
    KIBANA_SYSTEM_PASSWORD   = { New-Secret 32 }
    KIBANA_ENCRYPTION_KEY    = { New-Secret 40 }
    LOGSTASH_WRITER_PASSWORD = { New-Secret 32 }
    GRAFANA_ES_PASSWORD      = { New-Secret 32 }
    USE_LLM                  = { "false" }
    MEMORY_BACKEND           = { "memory" }
    SLACK_WEBHOOK_URL        = { "" }
}
$changed = $false
foreach ($k in $defaults.Keys) {
    if (-not $values.Contains($k)) { $values[$k] = & $defaults[$k]; $changed = $true }
}
if ($env:SLACK_WEBHOOK_URL) {
    if ($env:SLACK_WEBHOOK_URL -notmatch '^https://hooks\.slack\.com/') {
        throw "SLACK_WEBHOOK_URL must start with https://hooks.slack.com/"
    }
    if ($values["SLACK_WEBHOOK_URL"] -ne $env:SLACK_WEBHOOK_URL) { $values["SLACK_WEBHOOK_URL"] = $env:SLACK_WEBHOOK_URL; $changed = $true }
}
if ($changed) {
    $lines = @("# CodeGuardian AI local secrets (gitignored). Kibana: user elastic + ELASTIC_PASSWORD.",
               "# Grafana keeps the admin password it was first started with (volume grafana-data).")
    $lines += $values.Keys | ForEach-Object { "$_=$($values[$_])" }
    [IO.File]::WriteAllLines($EnvFile, [string[]]$lines)
    Write-Host "Saved passwords in $EnvFile (gitignored)" -ForegroundColor Yellow
}

# The variables come only from the env file: clear shell copies so they cannot override it.
foreach ($k in $values.Keys) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }

$files = @("-f", "$Root\docker-compose.yml")
if (-not $NoElk) { $files += @("-f", "$Root\docker-compose.elk.yml") }
if ($AI) {
    # Azure OpenAI / AI Search settings from .env, only into this process (compose passes them to the agents).
    $aiEnv = Read-EnvFile (Join-Path $Root ".env")
    $need = "AOAI_ENDPOINT", "AOAI_API_KEY", "AOAI_API_VERSION", "CHAT_DEPLOYMENT", "EMBED_DEPLOYMENT",
            "EMBED_DIMENSIONS", "SEARCH_ENDPOINT", "SEARCH_INDEX", "SEARCH_API_KEY"
    foreach ($k in $need) { if ($aiEnv.Contains($k) -and $aiEnv[$k]) { Set-Item "Env:$k" $aiEnv[$k] } }
    foreach ($k in "AOAI_ENDPOINT", "AOAI_API_KEY", "CHAT_DEPLOYMENT") {
        if (-not (Test-Path "Env:$k")) { throw "-AI needs $k in .env" }
    }
    if ((Test-Path Env:SEARCH_ENDPOINT) -and (Test-Path Env:SEARCH_API_KEY) -and (Test-Path Env:EMBED_DEPLOYMENT)) {
        $env:RAG_ENABLED = "true"
    } else {
        $env:RAG_ENABLED = "false"
        Write-Host "No AI Search in .env: the AI runs without the knowledge base (RAG off)" -ForegroundColor Yellow
    }
    $files += @("-f", "$Root\docker-compose.ai.yml")
    Write-Host "AI agents ON (keys from .env, not written anywhere else)" -ForegroundColor Yellow
}
$compose = @("compose", "--project-directory", $Root, "--env-file", $EnvFile) + $files

if ($Stop) {
    & docker @compose -f "$Root\docker-compose.elk.yml" stop  # -AI not needed to stop
    exit $LASTEXITCODE
}

Write-Host "==> Build and start the containers (first time: several minutes)" -ForegroundColor Cyan
& docker @compose up -d --build --wait --remove-orphans
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed" }
if (-not $NoElk) {
    Write-Host "==> Kibana data view 'CodeGuardian logs'" -ForegroundColor Cyan
    & docker @compose run --rm kibana-setup
    if ($LASTEXITCODE -ne 0) { throw "kibana-setup failed" }
}
& docker @compose ps --format "table {{.Service}}\t{{.Status}}"

Write-Host ""
Write-Host "Running. App http://127.0.0.1:8000/ui  Grafana http://127.0.0.1:3001  Prometheus http://127.0.0.1:9090" -ForegroundColor Green
Write-Host "         Alerts go to Slack (and Grafana -> Alerting, Kibana 'CodeGuardian - alerts')" -ForegroundColor Green
if (-not $NoElk) {
    Write-Host "         Kibana http://127.0.0.1:5601  user: elastic  password: ELASTIC_PASSWORD in .env.monitoring" -ForegroundColor Green
}
if (-not $values["SLACK_WEBHOOK_URL"]) {
    Write-Host "Slack: no webhook yet. Set `$env:SLACK_WEBHOOK_URL and run this again." -ForegroundColor Yellow
}
