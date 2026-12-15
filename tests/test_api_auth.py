"""Phase 12: orchestrator API authentication (bearer API keys; X-User only in dev)."""

import asyncio

import pytest
from fastapi import HTTPException

from common.config import Settings
from memory import api

TOKEN = "t" * 32  # gitleaks:allow


@pytest.fixture
def settings(monkeypatch):
    def use(**kw):
        s = Settings(_env_file=None, **kw)
        monkeypatch.setattr("common.config.get_settings", lambda: s)

    return use


def _call(authorization=None, x_user=None):
    return asyncio.run(api.current_user(authorization=authorization, x_user=x_user))


def test_bearer_key_identifies_user(settings):
    settings(api_keys=f"alice:{TOKEN},bob:{'b' * 32}")
    assert _call(f"Bearer {TOKEN}") == "alice"
    assert _call("Bearer " + "b" * 32) == "bob"


@pytest.mark.parametrize("auth", [None, "Bearer wrong", f"Basic {TOKEN}", "Bearer "])
def test_bad_or_missing_key_rejected_and_x_user_ignored(settings, auth):
    settings(api_keys=f"alice:{TOKEN}")
    with pytest.raises(HTTPException) as e:
        _call(auth, x_user="alice")
    assert e.value.status_code == 401


def test_short_tokens_never_accepted(settings):
    settings(api_keys="alice:short")
    with pytest.raises(HTTPException):
        _call("Bearer short")


def test_cloud_refuses_x_user_when_keys_missing(settings):
    settings(require_api_auth=True)
    with pytest.raises(HTTPException) as e:
        _call(x_user="alice")
    assert "not configured" in e.value.detail


def test_dev_falls_back_to_x_user(settings):
    settings()
    assert _call(x_user="dev") == "dev"
    with pytest.raises(HTTPException):
        _call()
