<#
.SYNOPSIS
  Open an SSH tunnel to the VM so its web pages open on this computer (nothing is open to the internet).

  App         http://127.0.0.1:18000/ui
  Grafana     http://127.0.0.1:13001        (admin / your GRAFANA_ADMIN_PASSWORD)
  Prometheus  http://127.0.0.1:19090
  Kibana      http://127.0.0.1:15601        (elastic / your ELASTIC_PASSWORD)

  Local ports differ from the VM's (8000, 3001, 9090, 5601) so they never clash with a local Docker stack.
  Keep this window open while you use the pages; Ctrl+C closes the tunnel.

.EXAMPLE
  .\infra\vm\tunnel.ps1 -Ip 52.234.30.40
#>
param(
    [Parameter(Mandatory)] [string] $Ip,
    [string] $User = "azureuser",
    [string] $Key = "$env:USERPROFILE\.ssh\vm-cg-gowdhami"
)
Write-Host "Tunnel to $Ip open - keep this window open, Ctrl+C to close." -ForegroundColor Green
Write-Host "  App        http://127.0.0.1:18000/ui"
Write-Host "  Grafana    http://127.0.0.1:13001"
Write-Host "  Prometheus http://127.0.0.1:19090"
Write-Host "  Kibana     http://127.0.0.1:15601"
& ssh -i $Key -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 `
    -L 18000:127.0.0.1:8000 -L 13001:127.0.0.1:3001 -L 19090:127.0.0.1:9090 -L 15601:127.0.0.1:5601 `
    "$User@$Ip"
