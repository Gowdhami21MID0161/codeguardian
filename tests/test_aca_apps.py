"""Phase 12: Container Apps definitions (infra/aca_apps.py) — ingress, secrets, workspace, images."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("aca_apps", ROOT / "infra" / "aca_apps.py")
aca = importlib.util.module_from_spec(_spec)
sys.modules["aca_apps"] = aca  # dataclasses look the module up while the class is created
_spec.loader.exec_module(aca)

IDENTITY = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-codeguard"


def _deployment(secrets=("a2a-auth-secret", "webhook-secret", "api-keys", "github-app-key")):
    return aca.Deployment(
        location="centralindia",
        environment_id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/managedEnvironments/cae",
        identity_id=IDENTITY,
        acr_server="acrx.azurecr.io",
        tag="abc1234",
        keyvault_url="https://kv-x.vault.azure.net/",
        available_secrets=frozenset(secrets),
        env={"AOAI_ENDPOINT": "https://x.services.ai.azure.com/", "IDENTITY_CLIENT_ID": "cid", "EMPTY": ""},
    )


def _env(doc):
    return {e["name"]: e for e in doc["properties"]["template"]["containers"][0]["env"]}


def test_nine_apps_and_only_orchestrator_is_public():
    apps = aca.build_apps(_deployment())
    assert len(apps) == 9
    public = [n for n, d in apps.items() if d["properties"]["configuration"]["ingress"]["external"]]
    assert public == ["orchestrator"]
    orch = apps["orchestrator"]["properties"]["configuration"]["ingress"]
    assert orch["allowInsecure"] is False  # public endpoint is HTTPS only


def test_secrets_are_key_vault_references_never_values():
    apps = aca.build_apps(_deployment())
    blob = json.dumps(apps)
    for app in apps.values():
        for s in app["properties"]["configuration"]["secrets"]:
            assert set(s) == {"name", "keyVaultUrl", "identity"}
            assert s["keyVaultUrl"] == f"https://kv-x.vault.azure.net/secrets/{s['name']}"
            assert s["identity"] == IDENTITY
    for key in ("AOAI_API_KEY", "SEARCH_API_KEY", "COSMOS_KEY", "CLIENT_SECRET"):
        assert key not in blob
    assert _env(apps["orchestrator"])["A2A_AUTH_SECRET"] == {
        "name": "A2A_AUTH_SECRET",
        "secretRef": "a2a-auth-secret",
    }


def test_github_key_only_reaches_github_facing_servers():
    apps = aca.build_apps(_deployment())
    with_key = sorted(n for n, d in apps.items() if "GITHUB_PRIVATE_KEY" in _env(d))
    assert with_key == ["github-mcp", "repo-mcp"]
    with_webhook = [n for n, d in apps.items() if "WEBHOOK_SECRET" in _env(d)]
    assert with_webhook == ["orchestrator"]


def test_optional_secrets_skipped_required_enforced():
    apps = aca.build_apps(_deployment(secrets=("a2a-auth-secret", "webhook-secret", "api-keys")))
    assert "GITHUB_PRIVATE_KEY" not in _env(apps["repo-mcp"])
    with pytest.raises(ValueError, match="a2a-auth-secret"):
        aca.build_apps(_deployment(secrets=("webhook-secret", "api-keys")))


def test_workspace_rw_for_repo_mcp_readonly_for_analysers():
    apps = aca.build_apps(_deployment())
    vols = {n: d["properties"]["template"].get("volumes") for n, d in apps.items()}
    assert vols["repo-mcp"][0]["storageName"] == "work"
    assert vols["analysis-mcp"][0]["storageName"] == "work-ro"
    assert all(v is None for n, v in vols.items() if n not in ("repo-mcp", "analysis-mcp"))


def test_images_tagged_and_pulled_with_identity():
    d = aca.build_apps(_deployment())["scanner-agent"]
    c = d["properties"]["template"]["containers"][0]
    assert c["image"] == "acrx.azurecr.io/codeguardian/scanner-agent:abc1234"
    assert d["properties"]["configuration"]["registries"] == [
        {"server": "acrx.azurecr.io", "identity": IDENTITY}
    ]
    assert {p["type"] for p in c["probes"]} == {"Startup", "Liveness", "Readiness"}


def test_orchestrator_uses_cloud_backends_and_single_replica():
    d = aca.build_apps(_deployment())["orchestrator"]
    env = {k: v.get("value") for k, v in _env(d).items()}
    assert (
        env["AGENT_TRANSPORT"] == "a2a" and env["MEMORY_BACKEND"] == "cosmos" and env["REPORT_SINK"] == "blob"
    )
    assert env["REQUIRE_API_AUTH"] == "true" and _env(d)["API_KEYS"]["secretRef"] == "api-keys"
    assert env["REPO_ALLOW_LOCAL"] == "false" and env["ALLOW_DEBUG_HOOKS"] == "false"
    assert env["SCANNER_AGENT_URL"] == "http://scanner-agent"
    assert "EMPTY" not in env  # empty settings are not sent
    assert d["properties"]["template"]["scale"]["maxReplicas"] == 1


def test_every_dockerfile_exists():
    for app in aca.APPS:
        assert (ROOT / app.dockerfile).is_file(), app.dockerfile


def test_shared_env_never_copies_keys():
    from common.config import Settings

    s = Settings(
        _env_file=None, aoai_api_key="k" * 20, cosmos_key="c" * 20, chat_deployment="gpt"
    )  # gitleaks:allow
    env = aca.shared_env(s, "https://orch.example")
    assert env["CHAT_DEPLOYMENT"] == "gpt" and env["USE_LLM"] == "true"
    assert not any("KEY" in k for k in env)
