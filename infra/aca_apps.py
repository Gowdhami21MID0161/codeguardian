"""Phase 12: Azure Container Apps definitions for the 9 CodeGuardian services.

Pure function `build_apps()` turns settings + deployment facts into one `az containerapp create --yaml`
document per app (JSON is valid YAML). `infra/phase12_deploy.ps1` calls this module's CLI, which writes
the files to .work/aca/ (gitignored). No secret value is ever written: secrets are Key Vault references
resolved by Container Apps with the managed identity `id-codeguard`.

Security shape (spec rule 9): only the orchestrator has external ingress; every other app is internal to
the environment. analysis-mcp mounts the scan workspace read-only; only repo-mcp writes it.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Key Vault secret name -> environment variable. Optional ones are skipped if not in the vault.
SECRETS = {
    "a2a-auth-secret": "A2A_AUTH_SECRET",
    "webhook-secret": "WEBHOOK_SECRET",
    "github-app-key": "GITHUB_PRIVATE_KEY",
    "appinsights-connection-string": "APPLICATIONINSIGHTS_CONNECTION_STRING",
    "api-keys": "API_KEYS",
}
REQUIRED_SECRETS = {"a2a-auth-secret", "webhook-secret", "api-keys"}
WORKSPACE_UID = 10001  # the non-root user in every image


@dataclass(frozen=True)
class AppSpec:
    name: str
    dockerfile: str
    port: int
    external: bool = False
    cpu: float = 0.5
    memory: str = "1Gi"
    min_replicas: int = 1
    max_replicas: int = 5
    agent_name: str | None = None  # A2A identity (agents + orchestrator)
    secrets: tuple[str, ...] = ()
    workspace: str | None = None  # "rw" | "ro"
    extra_env: dict[str, str] = field(default_factory=dict)


AGENT_SECRETS = ("a2a-auth-secret", "appinsights-connection-string")
APPS: tuple[AppSpec, ...] = (
    AppSpec("repo-mcp", "mcp_servers/repo_mcp/Dockerfile", 8101, workspace="rw",
            secrets=("github-app-key", "appinsights-connection-string")),
    AppSpec("analysis-mcp", "mcp_servers/analysis_mcp/Dockerfile", 8102, cpu=2.0, memory="4Gi", workspace="ro",
            secrets=("appinsights-connection-string",)),
    AppSpec("github-mcp", "mcp_servers/github_mcp/Dockerfile", 8103,
            secrets=("github-app-key", "appinsights-connection-string")),
    AppSpec("scanner-agent", "services/scanner_agent/Dockerfile", 8201, cpu=1.0, memory="2Gi",
            agent_name="scanner", secrets=AGENT_SECRETS),
    AppSpec("validator-agent", "services/validator_agent/Dockerfile", 8202, agent_name="validator",
            secrets=AGENT_SECRETS),
    AppSpec("report-agent", "services/report_agent/Dockerfile", 8203, agent_name="report", secrets=AGENT_SECRETS),
    AppSpec("report-validator-agent", "services/report_validator_agent/Dockerfile", 8204,
            agent_name="report-validator", secrets=AGENT_SECRETS),
    AppSpec("pr-gate-agent", "services/pr_gate_agent/Dockerfile", 8205, agent_name="pr-gate", secrets=AGENT_SECRETS),
    # One replica: running scans, webhook de-duplication and polling state live in this process.
    AppSpec("orchestrator", "services/orchestrator/Dockerfile", 8000, external=True, cpu=1.0, memory="2Gi",
            max_replicas=1, agent_name="orchestrator",
            secrets=("a2a-auth-secret", "webhook-secret", "api-keys", "appinsights-connection-string"),
            extra_env={"REQUIRE_API_AUTH": "true", "AGENT_TRANSPORT": "a2a", "MEMORY_BACKEND": "cosmos", "REPORT_SINK": "blob",
                       "REPO_ALLOW_LOCAL": "false", "ALLOW_DEBUG_HOOKS": "false"}),
)  # fmt: skip


@dataclass(frozen=True)
class Deployment:
    """Facts about the target environment (from the deploy script / settings)."""

    location: str
    environment_id: str
    identity_id: str  # user-assigned identity resource id
    acr_server: str  # <name>.azurecr.io
    tag: str
    keyvault_url: str
    available_secrets: frozenset[str]
    env: dict[str, str]  # non-secret settings shared by the apps


def internal_urls() -> dict[str, str]:
    """Service discovery inside the environment: http://<app> reaches the app's ingress."""
    return {
        "REPO_MCP_URL": "http://repo-mcp/mcp",
        "ANALYSIS_MCP_URL": "http://analysis-mcp/mcp",
        "GITHUB_MCP_URL": "http://github-mcp/mcp",
        "SCANNER_AGENT_URL": "http://scanner-agent",
        "VALIDATOR_AGENT_URL": "http://validator-agent",
        "REPORT_AGENT_URL": "http://report-agent",
        "REPORT_VALIDATOR_AGENT_URL": "http://report-validator-agent",
        "PR_GATE_AGENT_URL": "http://pr-gate-agent",
    }


def image(d: Deployment, app: AppSpec) -> str:
    return f"{d.acr_server}/codeguardian/{app.name}:{d.tag}"


def build_app(d: Deployment, app: AppSpec) -> dict:
    missing = REQUIRED_SECRETS & set(app.secrets) - d.available_secrets
    if missing:
        raise ValueError(f"{app.name}: Key Vault secret(s) missing: {sorted(missing)}")
    secrets = [s for s in app.secrets if s in d.available_secrets]
    vault = d.keyvault_url.rstrip("/")

    env = {**d.env, **internal_urls(), "USE_MCP": "true", "LOG_LEVEL": "INFO",
           "OTEL_SERVICE_NAME": app.name, **app.extra_env}  # fmt: skip
    if app.agent_name:
        env["AGENT_NAME"] = app.agent_name
    if app.workspace:
        env["REPO_WORK_ROOT"] = "/work"
    env_list = [{"name": k, "value": v} for k, v in sorted(env.items()) if v != ""]
    env_list += [{"name": SECRETS[s], "secretRef": s} for s in secrets]

    container = {
        "name": app.name,
        "image": image(d, app),
        "resources": {"cpu": app.cpu, "memory": app.memory},
        "env": env_list,
        "probes": [
            {"type": "Startup", "httpGet": {"path": "/health", "port": app.port},
             "periodSeconds": 10, "failureThreshold": 30},
            {"type": "Liveness", "httpGet": {"path": "/health", "port": app.port}, "periodSeconds": 30},
            {"type": "Readiness", "httpGet": {"path": "/health", "port": app.port}, "periodSeconds": 10},
        ],
    }  # fmt: skip
    volumes = []
    if app.workspace:
        storage = "work" if app.workspace == "rw" else "work-ro"
        container["volumeMounts"] = [{"volumeName": "work", "mountPath": "/work"}]
        volumes = [{
            "name": "work", "storageType": "AzureFile", "storageName": storage,
            "mountOptions": f"uid={WORKSPACE_UID},gid={WORKSPACE_UID},dir_mode=0750,file_mode=0640",
        }]  # fmt: skip

    template = {
        "containers": [container],
        "scale": {
            "minReplicas": app.min_replicas,
            "maxReplicas": app.max_replicas,
            "rules": [{"name": "http-concurrency", "http": {"metadata": {"concurrentRequests": "20"}}}],
        },
    }
    if volumes:
        template["volumes"] = volumes

    return {
        "location": d.location,
        "identity": {"type": "UserAssigned", "userAssignedIdentities": {d.identity_id: {}}},
        "properties": {
            "environmentId": d.environment_id,
            "configuration": {
                "activeRevisionsMode": "Single",
                "ingress": {
                    "external": app.external,
                    "targetPort": app.port,
                    "transport": "http",
                    # internal hops stay inside the environment; the public endpoint is HTTPS only
                    "allowInsecure": not app.external,
                },
                "registries": [{"server": d.acr_server, "identity": d.identity_id}],
                "secrets": [
                    {"name": s, "keyVaultUrl": f"{vault}/secrets/{s}", "identity": d.identity_id}
                    for s in secrets
                ],
            },
            "template": template,
        },
    }


def build_apps(d: Deployment) -> dict[str, dict]:
    return {app.name: build_app(d, app) for app in APPS}


SHARED_SETTINGS = (
    "aoai_endpoint", "aoai_api_version", "chat_deployment", "embed_deployment", "search_endpoint",
    "search_index", "cosmos_endpoint", "cosmos_db", "blob_account_url", "report_container",
    "identity_client_id", "foundry_project_endpoint", "report_validator_backend", "github_app_id",
    "github_installation_id", "repo_allowed_owners", "github_check_name",
)  # fmt: skip


def shared_env(settings, public_base_url: str) -> dict[str, str]:
    """Non-secret settings for every app. API keys are never copied: in Azure the identity is used."""
    env = {
        k.upper(): "" if getattr(settings, k) is None else str(getattr(settings, k)) for k in SHARED_SETTINGS
    }
    env["USE_LLM"] = "true"
    env["PUBLIC_BASE_URL"] = public_base_url
    return env


def main() -> None:
    import sys

    sys.path.insert(0, str(ROOT))
    from common.config import get_settings

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--environment-id", required=True)
    p.add_argument("--identity-id", required=True)
    p.add_argument("--acr-server", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--public-base-url", required=True)
    p.add_argument("--secrets", default="", help="comma list of secret names present in Key Vault")
    p.add_argument("--out", default=str(ROOT / ".work" / "aca"))
    p.add_argument("--list", action="store_true", help="print 'name dockerfile' per app and exit")
    a = p.parse_args()
    if a.list:
        for app in APPS:
            print(app.name, app.dockerfile)
        return
    s = get_settings()
    if not s.keyvault_url:
        raise SystemExit("KEYVAULT_URL is not set in .env")
    d = Deployment(
        location=s.location or "centralindia",
        environment_id=a.environment_id,
        identity_id=a.identity_id,
        acr_server=a.acr_server,
        tag=a.tag,
        keyvault_url=s.keyvault_url,
        available_secrets=frozenset(x for x in a.secrets.split(",") if x),
        env=shared_env(s, a.public_base_url),
    )
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, doc in build_apps(d).items():
        (out / f"{name}.yaml").write_text(json.dumps(doc, indent=2), encoding="utf-8")
        print(out / f"{name}.yaml")


if __name__ == "__main__":
    main()
