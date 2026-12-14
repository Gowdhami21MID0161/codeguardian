import asyncio
import time

from azure.core.credentials import AccessToken

import common.azure_clients as ac
from common.config import Settings


class SlowCredential:
    """Like DefaultAzureCredential running `az`: synchronous and slow."""

    def get_token(self, *scopes, **kwargs):
        time.sleep(0.4)
        return AccessToken("fake-token", int(time.time()) + 3600)  # gitleaks:allow (fake test value)


def test_chat_model_token_refresh_does_not_block_event_loop(monkeypatch):
    """Regression: a sync token provider froze the orchestrator API for seconds during scans."""
    monkeypatch.setattr(ac, "get_credential", lambda: SlowCredential())
    model = ac.get_chat_model(Settings(_env_file=None, aoai_endpoint="https://example.openai.azure.com/"))
    assert model.azure_ad_async_token_provider is not None

    async def scenario():
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.02)
                ticks += 1

        t = asyncio.create_task(ticker())
        token = await model.azure_ad_async_token_provider()
        t.cancel()
        return token, ticks

    token, ticks = asyncio.run(scenario())
    assert token == "fake-token" and ticks >= 10  # the loop kept running while the token was fetched


# ------------------------------------------------------------------ dev without `az login`
def _fresh(monkeypatch, **kw):
    """Settings built here, never from the real .env (which may hold the user's keys)."""
    from common import azure_clients
    from common.config import Settings

    for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    s = Settings(_env_file=None, aoai_endpoint="https://res.services.ai.azure.com/api/projects/p", **kw)
    monkeypatch.setattr(azure_clients, "get_settings", lambda: s)
    azure_clients.get_credential.cache_clear()
    return azure_clients


def test_api_keys_used_when_set(monkeypatch):
    from azure.core.credentials import AzureKeyCredential

    ac = _fresh(
        monkeypatch, AOAI_API_KEY="k-aoai", SEARCH_API_KEY="k-search", COSMOS_KEY="k-cosmos"
    )  # gitleaks:allow
    try:
        client = ac.get_openai_client()
        assert client.api_key == "k-aoai" and str(client.base_url).startswith(
            "https://res.services.ai.azure.com/"
        )
        assert isinstance(ac.search_credential(), AzureKeyCredential)
        assert ac.cosmos_credential() == "k-cosmos"
        assert ac.get_chat_model().openai_api_key.get_secret_value() == "k-aoai"
    finally:
        ac.get_credential.cache_clear()


def test_service_principal_when_set_else_default(monkeypatch):
    from azure.identity import ClientSecretCredential, DefaultAzureCredential

    ac = _fresh(
        monkeypatch, AZURE_TENANT_ID="t", AZURE_CLIENT_ID="c", AZURE_CLIENT_SECRET="s"
    )  # gitleaks:allow
    try:
        assert isinstance(ac.get_credential(), ClientSecretCredential)
        assert type(ac.get_async_credential()).__name__ == "ClientSecretCredential"
        assert isinstance(ac.search_credential(), ClientSecretCredential)  # no key -> Entra
        ac = _fresh(monkeypatch)
        assert isinstance(ac.get_credential(), DefaultAzureCredential)  # keyless default unchanged
    finally:
        ac.get_credential.cache_clear()
