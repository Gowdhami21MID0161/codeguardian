"""Model deny-list (spec section 9: "exclude files that match a deny-list, for example secrets and
customer data"). Content of matching files is never put into an LLM prompt: the scanner does not pick
them for LLM review, read/search tools return a placeholder, and validators judge findings in them on
the static-analysis evidence alone. Analysers (e.g. Gitleaks) still scan them, so secrets are found.

Patterns are case-insensitive globs, matched against the file name and the full relative path.
LLM_DENY_GLOBS adds patterns (comma-separated); the defaults cannot be switched off by the repository.
"""

from __future__ import annotations

import fnmatch
from functools import lru_cache
from pathlib import PurePosixPath

DEFAULT_DENY = (
    # secrets and key material
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", ".netrc", ".pgpass", ".htpasswd", "*.ovpn",
    "*secret*", "*credential*", "*password*", ".npmrc", ".pypirc", "*.tfstate", "*.tfstate.*",
    # customer / production data
    "*.sqlite", "*.sqlite3", "*.db", "*.dump", "*.sql.gz", "*.bak", "*.csv", "*.tsv", "*.xlsx", "*.xls",
    "*.parquet", "*.jsonl", "*customer*", "*/data/prod/*", "*/backups/*",
)  # fmt: skip


@lru_cache(maxsize=8)
def _patterns(extra: str) -> tuple[str, ...]:
    return DEFAULT_DENY + tuple(p.strip().lower() for p in extra.split(",") if p.strip())


def llm_denied(path: str, extra: str | None = None) -> bool:
    if extra is None:
        from common.config import get_settings

        extra = get_settings().llm_deny_globs
    p = PurePosixPath(path.replace("\\", "/").lower())
    full, name = str(p), p.name
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(full, pat) for pat in _patterns(extra or ""))


def withheld(path: str) -> str:
    return (
        f"[content of {path} withheld: the file matches the model deny-list (secrets or customer data). "
        "Judge findings in it on the static-analysis evidence only.]"
    )
