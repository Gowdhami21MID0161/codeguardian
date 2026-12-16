"""Phase 12: put the deployment secrets into Key Vault (values are never printed or written to disk).

    .\\.venv\\Scripts\\python.exe infra\\phase12_secrets.py            # set missing secrets only
    .\\.venv\\Scripts\\python.exe infra\\phase12_secrets.py --rotate   # also regenerate random ones

Sources: random (a2a-auth-secret, api-keys), .env (webhook-secret, aoai/search keys, GitHub App key file),
`az` (registry admin password, storage key, App Insights connection string). The API key for the
orchestrator is also written to .env as ORCHESTRATOR_API_TOKEN so local check scripts can call it.
Needs `az login` with access to the vault (infra/phase12_resources.ps1 grants it).
"""

from __future__ import annotations

import argparse
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

AZ = shutil.which("az") or shutil.which("az.cmd") or "az"


def az(*args: str) -> str:
    r = subprocess.run([AZ, *args, "--only-show-errors"], capture_output=True, text=True)  # noqa: S603
    if r.returncode != 0:
        raise SystemExit(f"az {' '.join(args[:4])} ... failed: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


def set_env_line(key: str, value: str) -> None:
    p = ROOT / ".env"
    t = p.read_text(encoding="utf-8")
    line = f"{key}={value}"
    t = (
        re.sub(rf"^{key}=.*$", line, t, count=1, flags=re.M)
        if re.search(rf"^{key}=", t, re.M)
        else t.rstrip("\n") + f"\n{line}\n"
    )
    p.write_text(t, encoding="utf-8")


def main() -> int:
    from common.config import get_settings

    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true")
    ap.add_argument("--rg", default=None)
    ap.add_argument("--storage", default="stcggowdhami")
    ap.add_argument("--appinsights", default="appi-cg-gowdhami")
    a = ap.parse_args()
    s = get_settings()
    rg = a.rg or s.resource_group
    if not s.keyvault_url or not s.acr_name or not rg:
        raise SystemExit("KEYVAULT_URL, ACR_NAME and RESOURCE_GROUP must be set in .env")
    vault = s.keyvault_url.split("//", 1)[1].split(".", 1)[0]
    have = set(
        az("keyvault", "secret", "list", "--vault-name", vault, "--query", "[].name", "-o", "tsv").split()
    )

    def put(name: str, value: str | None, *, rotate_ok: bool = False) -> None:
        if not value:
            print(f"  {name:32} skipped (no value)")
            return
        if name in have and not (a.rotate and rotate_ok) and name not in ALWAYS:
            print(f"  {name:32} already set")
            return
        # Through a private temp file: az.cmd (a batch file) cuts command-line values at the first newline,
        # which silently truncated multi-line PEM keys. The file is deleted right after.
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "v"
            f.write_text(value, encoding="utf-8", newline="\n")
            az(
                "keyvault",
                "secret",
                "set",
                "--vault-name",
                vault,
                "-n",
                name,
                "--file",
                str(f),
                "--encoding",
                "utf-8",
                "-o",
                "none",
            )
        print(f"  {name:32} set ({len(value)} chars)")

    # values that follow their source and are refreshed on every run
    ALWAYS = {"acr-password", "blob-account-key", "appinsights-connection-string", "webhook-secret",
              "aoai-api-key", "search-api-key", "github-app-key"}  # fmt: skip

    put("a2a-auth-secret", secrets.token_urlsafe(36), rotate_ok=True)
    if "api-keys" not in have or a.rotate:
        token = secrets.token_urlsafe(32)
        put("api-keys", f"gowdhami:{token}", rotate_ok=True)
        set_env_line("ORCHESTRATOR_API_TOKEN", token)
        print("  ORCHESTRATOR_API_TOKEN written to .env")
    put("webhook-secret", s.webhook_secret.get_secret_value() if s.webhook_secret else None)
    put("aoai-api-key", s.aoai_api_key.get_secret_value() if s.aoai_api_key else None)
    put("search-api-key", s.search_api_key.get_secret_value() if s.search_api_key else None)
    key_path = s.github_private_key_path and (ROOT / s.github_private_key_path)
    put("github-app-key", key_path.read_text(encoding="utf-8") if key_path and key_path.is_file() else None)
    put(
        "acr-password",
        az("acr", "credential", "show", "-n", s.acr_name, "--query", "passwords[0].value", "-o", "tsv"),
    )
    put(
        "blob-account-key",
        az(
            "storage",
            "account",
            "keys",
            "list",
            "-g",
            rg,
            "-n",
            a.storage,
            "--query",
            "[0].value",
            "-o",
            "tsv",
        ),
    )
    put("appinsights-connection-string", az("monitor", "app-insights", "component", "show", "-g", rg, "-a", a.appinsights,
                                            "--query", "connectionString", "-o", "tsv"))  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
