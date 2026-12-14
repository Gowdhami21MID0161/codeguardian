# Start the three MCP servers locally, each in its own window.
#   .\mcp_servers\run_local.ps1
# Then:  .\.venv\Scripts\python.exe -m mcp_servers.smoke_test
#   or   npx @modelcontextprotocol/inspector   (connect to http://127.0.0.1:8101/mcp, 8102, 8103)
param([string]$Gitleaks = "")

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$py   = Join-Path $root ".venv\Scripts\python.exe"

# Dev only: lets clone_repo copy the seeded repo from evaluation/ instead of cloning over https.
$env:REPO_ALLOW_LOCAL = "true"
if ($Gitleaks) { $env:GITLEAKS_BIN = $Gitleaks }
elseif (-not (Get-Command gitleaks -ErrorAction SilentlyContinue)) {
    $found = Get-ChildItem "$env:USERPROFILE\.cache\pre-commit" -Recurse -Filter gitleaks.exe -ErrorAction SilentlyContinue |
             Select-Object -First 1
    if ($found) { $env:GITLEAKS_BIN = $found.FullName }
}

foreach ($s in @(@("repo_mcp", 8101), @("analysis_mcp", 8102), @("github_mcp", 8103))) {
    Start-Process -FilePath $py -ArgumentList "-m", "mcp_servers.$($s[0]).server", "--port", $s[1] `
        -WorkingDirectory $root -WindowStyle Minimized
    Write-Host "started $($s[0]) on http://127.0.0.1:$($s[1])/mcp"
}
