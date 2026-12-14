"""GitHub App authentication: app JWT (RS256) -> installation access tokens, cached until near expiry.

Least privilege (CLAUDE.md rule 9): the same installation issues two narrowly scoped tokens:
    read  - contents:read, pull_requests:read, metadata:read   (clone, list PR files)
    write - checks:write, pull_requests:write, metadata:read   (check runs, reviews; PR Gate only)
Without a GitHub App configured, falls back to GITHUB_TOKEN / GITHUB_WRITE_TOKEN (dev; the Checks API
needs an App token, so check runs will fail without one).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import httpx

from common.config import Settings

READ_PERMISSIONS = {"contents": "read", "pull_requests": "read", "metadata": "read"}
WRITE_PERMISSIONS = {"checks": "write", "pull_requests": "write", "metadata": "read"}
REFRESH_MARGIN_SECONDS = 300

TokenProvider = Callable[[], str | None]


class GitHubAppError(RuntimeError):
    pass


class GitHubAppAuth:
    def __init__(
        self,
        app_id: str,
        private_key_pem: str,
        installation_id: int,
        api_url: str = "https://api.github.com",
        transport: httpx.BaseTransport | None = None,
    ):
        if not app_id or not private_key_pem or not installation_id:
            raise GitHubAppError("GitHub App needs GITHUB_APP_ID, a private key and GITHUB_INSTALLATION_ID")
        self.app_id, self.key, self.installation_id = str(app_id), private_key_pem, int(installation_id)
        self._http = httpx.Client(base_url=api_url, timeout=30, transport=transport)
        self._cache: dict[tuple, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def app_jwt(self) -> str:
        import jwt  # pyjwt[crypto]

        now = int(time.time())
        # iat 60 s in the past tolerates clock drift; GitHub allows at most 10 minutes of validity.
        return jwt.encode(
            {"iat": now - 60, "exp": now + 540, "iss": self.app_id}, self.key, algorithm="RS256"
        )

    def token(self, permissions: dict[str, str]) -> str:
        key = tuple(sorted(permissions.items()))
        with self._lock:
            cached = self._cache.get(key)
            if cached and cached[1] - REFRESH_MARGIN_SECONDS > time.time():
                return cached[0]
            r = self._http.post(
                f"/app/installations/{self.installation_id}/access_tokens",
                json={"permissions": permissions},
                headers={
                    "Authorization": f"Bearer {self.app_jwt()}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            if r.status_code >= 400:
                raise GitHubAppError(f"installation token request failed: {r.status_code}")
            data = r.json()
            expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
            self._cache[key] = (data["token"], expires)
            return data["token"]


def _private_key(s: Settings) -> str | None:
    if s.github_private_key:
        return s.github_private_key.get_secret_value().replace("\\n", "\n")
    if s.github_private_key_path:
        return Path(s.github_private_key_path).read_text(encoding="utf-8")
    return None


def app_configured(s: Settings) -> bool:
    return bool(
        s.github_app_id and s.github_installation_id and (s.github_private_key or s.github_private_key_path)
    )


_auth: dict[tuple, GitHubAppAuth] = {}


def _app_auth(s: Settings) -> GitHubAppAuth:
    key = (s.github_app_id, s.github_installation_id, s.github_api_url)
    if key not in _auth:
        _auth[key] = GitHubAppAuth(
            s.github_app_id, _private_key(s), s.github_installation_id, s.github_api_url
        )
    return _auth[key]


def read_token_provider(s: Settings) -> TokenProvider:
    if app_configured(s):
        auth = _app_auth(s)
        return lambda: auth.token(READ_PERMISSIONS)
    return lambda: s.github_token.get_secret_value() if s.github_token else None


def write_token_provider(s: Settings) -> TokenProvider:
    if app_configured(s):
        auth = _app_auth(s)
        return lambda: auth.token(WRITE_PERMISSIONS)
    return lambda: s.github_write_token.get_secret_value() if s.github_write_token else None
