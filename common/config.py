"""Configuration loader (keys from spec Appendix B).

Precedence, highest first: real environment variables, `.env`, `infra/phase1-outputs.env`.
Only endpoints and names live in these files. Secrets (webhook secret, GitHub App key) come from
Key Vault at runtime; Azure services are reached with DefaultAzureCredential, never keys.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent

# Later files override earlier ones.
ENV_FILES = (ROOT / "infra" / "phase1-outputs.env", ROOT / ".env")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILES,
        env_file_encoding="utf-8-sig",  # PowerShell writes a BOM
        extra="ignore",
        case_sensitive=False,
        env_ignore_empty=True,  # KEY= (empty, e.g. unset compose variables) means "use the default"
    )

    # Azure foundation (written by infra/phase1.ps1)
    resource_group: str | None = None
    location: str | None = None
    acr_name: str | None = None
    containerapps_env: str | None = None
    identity_client_id: str | None = None

    # Azure OpenAI (deployment names, not model names)
    aoai_endpoint: str | None = None
    aoai_api_version: str = "2024-10-21"
    chat_deployment: str = "chat"
    embed_deployment: str = "embed"

    # Knowledge base, memory, reports
    search_endpoint: str | None = None
    search_index: str = "security-knowledge"
    embed_dimensions: int = 1536  # text-embedding-3-small
    rag_top_k: int = 5  # spec 4.6: small top-k (4 to 6)
    rag_enabled: bool = True  # Phase 13 comparison: scanner without the knowledge tool
    scanner_prompt_version: str = "scanner-v2"  # Phase 13 comparison (services/scanner_agent/prompts.py)
    cosmos_endpoint: str | None = None
    # Local dev without `az login` (portal -> resource -> Keys). .env only, never committed; in Azure the
    # managed identity is used and these stay empty.
    aoai_api_key: SecretStr | None = None
    search_api_key: SecretStr | None = None
    cosmos_key: SecretStr | None = None
    # Service principal (portal: App registration + client secret) for Entra-only APIs such as the
    # Foundry Agent Service, when `az login` is not possible.
    azure_tenant_id: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: SecretStr | None = None
    cosmos_db: str = "codeguardian"
    blob_account_url: str | None = None
    blob_account_key: SecretStr | None = None  # when the identity cannot be given a Blob data role
    report_container: str = "reports"
    keyvault_url: str | None = None

    # GitHub (secrets: normally loaded from Key Vault, never committed)
    webhook_secret: SecretStr | None = None
    github_app_id: str | None = None
    github_private_key: SecretStr | None = None

    # GitHub tokens for local testing (Phase 3). Read-only for scanning; write scope kept separate.
    github_installation_id: int | None = None  # webhooks from other installations are ignored
    github_private_key_path: str | None = None  # PEM file (alternative to GITHUB_PRIVATE_KEY)
    github_check_name: str = "CodeGuardian AI"
    public_base_url: str | None = None  # Orchestrator URL reviewers can open (check details link)
    max_neighbour_files: int = 10  # PR scope: files importing a changed module are scanned too
    github_token: SecretStr | None = None
    github_write_token: SecretStr | None = None
    github_api_url: str = "https://api.github.com"

    # MCP server settings
    repo_work_root: str = str(ROOT / ".work")  # /work inside containers
    repo_allowed_hosts: str = "github.com"  # comma-separated hosts clone_repo may fetch from
    repo_allow_local: bool = False  # dev only: allow copying a local folder into the workspace
    repo_local_source_root: str = str(ROOT / "evaluation")
    # Web UI uploads (.zip of source code). Extracted with size/count limits, never executed.
    upload_enabled: bool = False
    # Semantic memory (spec 4.5): confirmed findings in a separate AI Search index. off | memory | search
    semantic_memory: str = "memory"
    semantic_memory_index: str = "finding-memory"
    # Extra model deny-list globs (comma-separated) on top of common.denylist.DEFAULT_DENY
    llm_deny_globs: str = ""
    upload_root: str = str(ROOT / ".work" / "uploads")
    samples_root: str = str(ROOT / "evaluation" / "samples")  # demo projects for the UI (dev only)
    max_upload_bytes: int = 20_000_000  # compressed .zip
    max_upload_unpacked_bytes: int = 100_000_000
    max_upload_entries: int = 3000
    max_file_bytes: int = 1_000_000
    tool_timeout_seconds: int = 300
    # Analysers live in their own environment (semgrep pins mcp<2, which clashes with ours).
    # Locally: .venv-tools; in the analysis-mcp container: the image's bin dir.
    analysis_tools_dir: str = str(ROOT / ".venv-tools" / "Scripts")
    gitleaks_bin: str = "gitleaks"
    semgrep_config: str = "p/python"  # point at a local rules folder for offline containers

    # MCP servers and A2A agents
    repo_mcp_url: str | None = None
    analysis_mcp_url: str | None = None
    github_mcp_url: str | None = None
    scanner_a2a_url: str | None = None
    validator_a2a_url: str | None = None
    report_a2a_url: str | None = None
    report_validator_a2a_url: str | None = None
    prgate_a2a_url: str | None = None

    # Foundry Agent Service (Phase 11)
    foundry_project_endpoint: str | None = None
    foundry_agent_id: str | None = None

    # Safety and cost limits: exceeding any of them fails closed
    max_files: int = 2000  # files in the checkout (a typical service repo is a few hundred)
    max_tokens_per_file: int = 8000
    max_tokens_per_scan: int = (
        400_000  # LLM input+output tokens of the scanner; above it the scan fails closed
    )
    scan_timeout_seconds: int = 600
    max_tool_calls: int = 50
    max_report_retries: int = 2
    max_llm_files: int = 8  # files the scanner sends to the LLM (top-ranked by risk)
    max_tool_calls_per_file: int = 6  # LLM tool calls while reviewing one file
    llm_concurrency: int = 3  # parallel file reviews (keep under the deployment's TPM)
    llm_timeout_seconds: int = 120
    # Orchestrator (Phase 8)
    memory_backend: str = "memory"  # memory (dev) | cosmos
    report_sink: str = "local"  # local (dev, .reports/) | blob
    use_mcp: bool = False  # reach tools over MCP (services) instead of in-process (dev)
    prometheus_metrics: bool = False  # serve /metrics for Prometheus (docker compose monitoring)
    use_llm: bool = True  # false = static analysers + mechanical checks only (offline / CI)
    run_timeout_seconds: int = 1200  # whole graph, fail closed when exceeded
    max_concurrent_scans: int = 2
    scan_group_size: int = 2  # files per fan-out branch of the LLM review
    repo_allowed_owners: str = ""  # comma list of GitHub owners that may be scanned; empty = any (dev only)
    # Orchestrator API callers (Phase 12): "user:token,user2:token2" from Key Vault. When set, callers
    # must send "Authorization: Bearer <token>"; REQUIRE_API_AUTH=true (cloud) refuses X-User fallback.
    api_keys: SecretStr | None = None
    require_api_auth: bool = False
    orchestrator_api_token: SecretStr | None = None  # client side: this machine's key for the deployed API
    allow_debug_hooks: bool = False  # dev only: lets POST /scans corrupt the report to test the retry loop
    max_validate_findings: int = 80  # findings the Code Validator sends to the LLM (most severe first)
    max_report_judgements: int = 25  # findings the Report Validator's LLM reviews (most severe first)
    # Microsoft agent platform (Phase 11)
    report_validator_backend: str = "local"  # local (LangChain judge) | foundry (Foundry-hosted agent)
    foundry_project_endpoint: str | None = None  # https://<resource>.services.ai.azure.com/api/projects/<p>
    foundry_report_validator_agent: str = "codeguardian-report-validator"
    foundry_agent_version: str | None = None  # None = latest version
    repo_mcp_public_url: str | None = None  # repo-mcp reachable from Foundry (optional MCP tool)
    # Agents over A2A (Phase 9)
    agent_transport: str = "local"  # local (in-process, dev/tests) | a2a (separate services)
    scanner_agent_url: str = "http://localhost:8201"
    validator_agent_url: str = "http://localhost:8202"
    report_agent_url: str = "http://localhost:8203"
    report_validator_agent_url: str = "http://localhost:8204"
    pr_gate_agent_url: str = "http://localhost:8205"
    a2a_timeout_seconds: int = 600  # one skill call; on timeout retry once, then fail closed
    a2a_auth_secret: SecretStr | None = None  # signs orchestrator->agent tokens (Key Vault in Phase 12)
    a2a_token_ttl_seconds: int = 120
    agent_name: str = "orchestrator"  # identity of this process when it calls / serves A2A

    log_level: str = "INFO"

    @field_validator("aoai_endpoint")
    @classmethod
    def _endpoint_base(cls, v: str | None) -> str | None:
        """Accept a pasted full URL (e.g. .../openai/v1/responses) and keep only https://host/."""
        if not v:
            return None
        u = urlparse(v.strip())
        if u.scheme != "https" or not u.hostname:
            raise ValueError("AOAI_ENDPOINT must be an https URL")
        return f"https://{u.hostname}/"


@lru_cache
def get_settings() -> Settings:
    return Settings()
