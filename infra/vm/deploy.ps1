<#
.SYNOPSIS
  Deploy CodeGuardian AI + Prometheus/Grafana + ELK to an Ubuntu VM over SSH (Docker Compose).

.DESCRIPTION
  1. Prepares the VM once (Docker, swap, Elasticsearch kernel setting)   - infra/vm/setup_vm.sh
  2. Packs the project (git-tracked + new files; never .env, .venv, keys) and copies it to ~/codeguardian
  3. First run only: writes ~/codeguardian/.secrets.env on the VM (chmod 600). Your two passwords come
     from this terminal; internal ones (A2A, Kibana, Logstash, Grafana->ES) are random. Nothing is saved
     on this computer or in git.
  4. Optional: $env:SLACK_WEBHOOK_URL (a Slack incoming webhook) -> ~/codeguardian/.slack.env (chmod 600);
     set it on any run to add or change it. Alertmanager then posts alerts to that Slack channel.
  5. docker compose up --build (app + Prometheus, Grafana, Alertmanager, node-exporter, cAdvisor
     + ELK), then the one-shot ELK setup
  Nothing is published to the internet: ports are bound to 127.0.0.1 on the VM; use tunnel.ps1.

.EXAMPLE
  $env:GRAFANA_ADMIN_PASSWORD = "<grafana password>"
  $env:ELASTIC_PASSWORD       = "<kibana password, user elastic>"
  $env:SLACK_WEBHOOK_URL      = "<https://hooks.slack.com/services/...>"   # optional
  .\infra\vm\deploy.ps1 -Ip 52.234.30.40
#>
param(
    [Parameter(Mandatory)] [string] $Ip,
    [string] $User = "azureuser",
    [string] $Key = "$env:USERPROFILE\.ssh\vm-cg-gowdhami",
    [switch] $NoElk
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
$Target = "$User@$Ip"
$SshOpts = @("-i", $Key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=30")

function Write-Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

function Invoke-Ssh([string] $Command, [string] $Stdin = $null) {
    if ($null -ne $Stdin) { $Stdin | & ssh @SshOpts $Target $Command } else { & ssh @SshOpts $Target $Command }
    if ($LASTEXITCODE -ne 0) { throw "ssh command failed ($LASTEXITCODE): $Command" }
}

function New-Secret([int] $Length = 32) {
    -join ((48..57) + (65..90) + (97..122) | Get-Random -Count $Length | ForEach-Object { [char]$_ })
}

if (-not (Test-Path $Key)) { throw "SSH key not found: $Key" }
$Files = if ($NoElk) { "-f docker-compose.yml" } else { "-f docker-compose.yml -f docker-compose.elk.yml" }
$Compose = "cd ~/codeguardian && docker compose --env-file .secrets.env --env-file .slack.env --env-file .sizing.env $Files"

Write-Step "Prepare the VM (Docker, swap) - once"
& scp @SshOpts -q "$Root\infra\vm\setup_vm.sh" "${Target}:/tmp/setup_vm.sh"
if ($LASTEXITCODE -ne 0) { throw "scp failed" }
Invoke-Ssh "sed -i 's/\r$//' /tmp/setup_vm.sh && sudo bash /tmp/setup_vm.sh"

Write-Step "Pack the project (no .env, no keys, no virtualenvs)"
$List = New-TemporaryFile
$Archive = Join-Path ([IO.Path]::GetTempPath()) "codeguardian-deploy.tgz"
$files = git -C $Root ls-files -co --exclude-standard | Where-Object {
    $_ -notmatch '(^|/)\.env($|\.)' -or $_ -eq '.env.example'
} | Where-Object { $_ -notmatch '\.(docx|pem|key|pfx)$' -and (Test-Path (Join-Path $Root $_)) }
[IO.File]::WriteAllLines($List.FullName, [string[]]$files)
& tar.exe -czf $Archive -C $Root -T $List.FullName
if ($LASTEXITCODE -ne 0) { throw "tar failed" }
Remove-Item $List
Write-Host ("    {0} files, {1:N1} MB" -f $files.Count, ((Get-Item $Archive).Length / 1MB))

Write-Step "Copy to ${Target}:~/codeguardian (keeps the VM's .secrets.env)"
& scp @SshOpts -q $Archive "${Target}:/tmp/codeguardian.tgz"
if ($LASTEXITCODE -ne 0) { throw "scp failed" }
Remove-Item $Archive
Invoke-Ssh ("mkdir -p ~/codeguardian && cd ~/codeguardian && " +
    "find . -mindepth 1 -maxdepth 1 ! -name .secrets.env ! -name .slack.env ! -name .sizing.env -exec rm -rf {} + && " +
    "tar -xzf /tmp/codeguardian.tgz && rm /tmp/codeguardian.tgz && " +
    "find . -name '*.sh' -exec sed -i 's/\r$//' {} +")

Write-Step "Secrets on the VM (~/codeguardian/.secrets.env, chmod 600)"
& ssh @SshOpts $Target "test -f ~/codeguardian/.secrets.env"
if ($LASTEXITCODE -eq 0) {
    Write-Host "    already there - kept (delete it on the VM to set new passwords)"
} else {
    if (-not $env:GRAFANA_ADMIN_PASSWORD -or (-not $env:ELASTIC_PASSWORD -and -not $NoElk)) {
        throw 'First deploy: set $env:GRAFANA_ADMIN_PASSWORD and $env:ELASTIC_PASSWORD in this terminal first'
    }
    $lines = @(
        "A2A_AUTH_SECRET=$(New-Secret 40)",
        "GRAFANA_ADMIN_PASSWORD=$env:GRAFANA_ADMIN_PASSWORD",
        "ELASTIC_PASSWORD=$env:ELASTIC_PASSWORD",
        "KIBANA_SYSTEM_PASSWORD=$(New-Secret 32)",
        "KIBANA_ENCRYPTION_KEY=$(New-Secret 40)",
        "LOGSTASH_WRITER_PASSWORD=$(New-Secret 32)",
        "GRAFANA_ES_PASSWORD=$(New-Secret 32)",
        "USE_LLM=false",
        "MEMORY_BACKEND=memory"
    )
    Invoke-Ssh "umask 077 && cat > ~/codeguardian/.secrets.env" -Stdin (($lines -join "`n") + "`n")
    Write-Host "    written"
}

Write-Step "Slack alerts (~/codeguardian/.slack.env, chmod 600)"
if ($env:SLACK_WEBHOOK_URL) {
    if ($env:SLACK_WEBHOOK_URL -notmatch '^https://hooks\.slack\.com/') { throw "SLACK_WEBHOOK_URL must start with https://hooks.slack.com/" }
    Invoke-Ssh "umask 077 && cat > ~/codeguardian/.slack.env" -Stdin "SLACK_WEBHOOK_URL=$env:SLACK_WEBHOOK_URL`n"
    Write-Host "    webhook saved on the VM"
} else {
    Invoke-Ssh "umask 077 && touch ~/codeguardian/.slack.env"
    $hasSlack = & ssh @SshOpts $Target "grep -c ^SLACK_WEBHOOK_URL=https ~/codeguardian/.slack.env"
    if ($hasSlack -eq "1") { Write-Host "    kept the webhook saved earlier" }
    else { Write-Host "    no webhook: alerts show in Prometheus/Alertmanager only (set `$env:SLACK_WEBHOOK_URL and re-run)" }
}

Write-Step "Memory sizing for this VM (~/codeguardian/.sizing.env)"
$memMb = [int](& ssh @SshOpts $Target "awk '/MemTotal/{print int(`$2/1024)}' /proc/meminfo")
if ($memMb -lt 12000) {
    # 4-8 GB VM: smaller Java/Node heaps; swap (setup_vm.sh) absorbs peaks. Slower, but fits.
    $sizing = "ES_HEAP=512m`nLS_HEAP=384m`nLS_WORKERS=1`nKIBANA_HEAP_MB=768`n"
    Write-Host "    $memMb MB RAM: small profile (Elasticsearch 512 MB, Logstash 384 MB, Kibana 768 MB)"
} else {
    $sizing = "ES_HEAP=1g`nLS_HEAP=512m`nLS_WORKERS=2`nKIBANA_HEAP_MB=1024`n"
    Write-Host "    $memMb MB RAM: standard profile"
}
Invoke-Ssh "cat > ~/codeguardian/.sizing.env" -Stdin $sizing

Write-Step "Build and start the containers (first time: 10-20 min)"
Invoke-Ssh "$Compose up -d --build --wait --remove-orphans"

if (-not $NoElk) {
    Write-Step "Kibana data view (ELK users were created before Logstash and Kibana started)"
    Invoke-Ssh "$Compose run --rm kibana-setup"
}

Write-Step "Status"
Invoke-Ssh "$Compose ps --format 'table {{.Service}}\t{{.Status}}'"
Write-Host ""
Write-Host "Deployed. Open the tunnel:  .\infra\vm\tunnel.ps1 -Ip $Ip" -ForegroundColor Green
