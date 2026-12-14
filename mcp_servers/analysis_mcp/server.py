"""analysis-mcp: static analysers exposed as MCP tools, output normalised to Finding JSON.

Run:  .\\.venv\\Scripts\\python.exe -m mcp_servers.analysis_mcp.server --port 8102
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from common.config import get_settings
from mcp_servers._http import serve
from mcp_servers.analysis_mcp.tools import AnalysisTools

tools = AnalysisTools(get_settings())
mcp = MCPServer(
    "analysis-mcp",
    instructions=(
        "Deterministic static analysis of a repo already cloned by repo-mcp. Every result is a list of "
        "Finding objects with evidence read from the real file. No code from the repo is executed."
    ),
)


@mcp.tool()
def run_semgrep(repo: str, config: str | None = None) -> dict:
    """Run Semgrep (default ruleset from SEMGREP_CONFIG) and return Finding JSON."""
    return tools.run_semgrep(repo, config)


@mcp.tool()
def run_bandit(repo: str) -> dict:
    """Run Bandit (Python security linter) and return Finding JSON."""
    return tools.run_bandit(repo)


@mcp.tool()
def run_dependency_audit(repo: str) -> dict:
    """Audit pinned requirements*.txt files with pip-audit (no package installation)."""
    return tools.run_dependency_audit(repo)


@mcp.tool()
def run_secret_scan(repo: str) -> dict:
    """Scan for hard-coded secrets with Gitleaks; secrets are masked in the evidence."""
    return tools.run_secret_scan(repo)


@mcp.tool()
def run_linter(repo: str) -> dict:
    """Run Ruff for bugs, error-handling problems and code smells."""
    return tools.run_linter(repo)


@mcp.tool()
def run_all(repo: str) -> dict:
    """Run every analyser. ok=false means at least one tool failed: callers must fail closed."""
    return tools.run_all(repo)


if __name__ == "__main__":
    serve(mcp, default_port=8102)
