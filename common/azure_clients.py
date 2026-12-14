"""Azure clients shared by all services.

Default is keyless (rule 6): managed identity in Azure, `az login` locally. For local dev where `az login`
is not possible: API keys from .env (AOAI_API_KEY, SEARCH_API_KEY, COSMOS_KEY) or a service principal
(AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET). Keys live only in the gitignored .env.
"""

from __future__ import annotations

import asyncio
from functools import lru_cache

from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI

from common.config import Settings, get_settings

COGNITIVE_SCOPE = "https://cognitiveservices.azure.com/.default"


def _service_principal(s: Settings) -> tuple[str, str, str] | None:
    if s.azure_tenant_id and s.azure_client_id and s.azure_client_secret:
        return s.azure_tenant_id, s.azure_client_id, s.azure_client_secret.get_secret_value()
    return None


def get_async_credential():
    """Async Entra credential (Foundry SDK aio clients); same choice as get_credential()."""
    s = get_settings()
    if sp := _service_principal(s):
        from azure.identity.aio import ClientSecretCredential

        return ClientSecretCredential(*sp)
    from azure.identity.aio import DefaultAzureCredential as AioDefault

    return AioDefault(managed_identity_client_id=s.identity_client_id or None,
                      exclude_interactive_browser_credential=True)  # fmt: skip


def search_credential():
    s = get_settings()
    if s.search_api_key:
        from azure.core.credentials import AzureKeyCredential

        return AzureKeyCredential(s.search_api_key.get_secret_value())
    return get_credential()


def cosmos_credential():
    s = get_settings()
    return s.cosmos_key.get_secret_value() if s.cosmos_key else get_credential()


def _aoai_key(s: Settings) -> str | None:
    return s.aoai_api_key.get_secret_value() if s.aoai_api_key else None


@lru_cache
def get_credential():
    """Service principal if configured; else az login locally / the managed identity in Container Apps."""
    s = get_settings()
    if sp := _service_principal(s):
        from azure.identity import ClientSecretCredential

        return ClientSecretCredential(*sp)
    return DefaultAzureCredential(
        managed_identity_client_id=s.identity_client_id or None,
        exclude_interactive_browser_credential=True,
    )


def async_token_provider(provider=None):
    """Async Entra token provider. The credential is synchronous (it may run `az` or probe IMDS); it is
    always called in a worker thread, never on the event loop."""
    provider = provider or get_bearer_token_provider(get_credential(), COGNITIVE_SCOPE)

    async def async_provider() -> str:
        return await asyncio.to_thread(provider)

    return async_provider


def get_chat_model(settings: Settings | None = None):
    """LangChain chat model for agents: temperature 0, keyless, bounded time and retries."""
    from langchain_openai import AzureChatOpenAI

    s = settings or get_settings()
    if not s.aoai_endpoint:
        raise RuntimeError("AOAI_ENDPOINT is not configured (infra/phase1-outputs.env)")
    if key := _aoai_key(s):
        auth = {"api_key": key}
    else:
        provider = get_bearer_token_provider(get_credential(), COGNITIVE_SCOPE)
        auth = {
            "azure_ad_token_provider": provider,
            "azure_ad_async_token_provider": async_token_provider(provider),
        }
    return AzureChatOpenAI(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.chat_deployment,
        api_version=s.aoai_api_version,
        **auth,
        temperature=0,
        timeout=s.llm_timeout_seconds,
        max_retries=5,
    )


def get_openai_client(settings: Settings | None = None) -> AzureOpenAI:
    s = settings or get_settings()
    if not s.aoai_endpoint:
        raise RuntimeError("AOAI_ENDPOINT is not configured (infra/phase1-outputs.env)")
    return AzureOpenAI(
        azure_endpoint=s.aoai_endpoint,
        **(
            {"api_key": key}
            if (key := _aoai_key(s))
            else {"azure_ad_token_provider": get_bearer_token_provider(get_credential(), COGNITIVE_SCOPE)}
        ),
        api_version=s.aoai_api_version,
        max_retries=5,  # backs off on 429 throttling
    )
