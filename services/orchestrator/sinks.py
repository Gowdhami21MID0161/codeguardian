"""Where finished reports go: local folder (dev) or Azure Blob Storage (identity, or key from Key Vault)."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Protocol

from common.config import ROOT, Settings

_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def _safe(part: str) -> str:
    return _SAFE.sub("_", part).strip("._") or "repo"


class ReportSink(Protocol):
    async def write(
        self, repo: str, scan_id: str, report_json: str, report_md: str, extra: dict | None = None
    ) -> str:
        """Store the renderings (json, md, + extra {'html': str, 'pdf': bytes}); return the JSON URL."""
        ...


class LocalReportSink:
    def __init__(self, root: Path | None = None):
        self.root = root or ROOT / ".reports"

    async def write(
        self, repo: str, scan_id: str, report_json: str, report_md: str, extra: dict | None = None
    ) -> str:
        folder = self.root / _safe(repo.replace("/", "__"))
        folder.mkdir(parents=True, exist_ok=True)
        base = folder / _safe(scan_id)
        await asyncio.to_thread(base.with_suffix(".json").write_text, report_json, "utf-8")
        await asyncio.to_thread(base.with_suffix(".md").write_text, report_md, "utf-8")
        for ext, content in (extra or {}).items():
            path = base.with_suffix(f".{_safe(ext)}")
            if isinstance(content, bytes):
                await asyncio.to_thread(path.write_bytes, content)
            else:
                await asyncio.to_thread(path.write_text, content, "utf-8")
        return base.with_suffix(".json").as_uri()


class BlobReportSink:
    def __init__(self, settings: Settings):
        if not settings.blob_account_url:
            raise RuntimeError("BLOB_ACCOUNT_URL is not configured")
        from azure.storage.blob import BlobServiceClient

        from common.azure_clients import get_credential

        # account key (from Key Vault) only where a Blob data role cannot be granted; else keyless
        cred = settings.blob_account_key.get_secret_value() if settings.blob_account_key else get_credential()
        self.container = BlobServiceClient(settings.blob_account_url, credential=cred).get_container_client(
            settings.report_container
        )

    async def write(
        self, repo: str, scan_id: str, report_json: str, report_md: str, extra: dict | None = None
    ) -> str:
        from azure.storage.blob import ContentSettings

        types = {"html": "text/html; charset=utf-8", "pdf": "application/pdf"}

        base = f"{_safe(repo.replace('/', '__'))}/{_safe(scan_id)}"

        def upload() -> str:
            for ext, content in (extra or {}).items():
                self.container.upload_blob(
                    f"{base}.{_safe(ext)}",
                    content,
                    overwrite=True,
                    content_settings=ContentSettings(content_type=types.get(ext, "application/octet-stream")),
                )
            self.container.upload_blob(
                f"{base}.md",
                report_md,
                overwrite=True,
                content_settings=ContentSettings(content_type="text/markdown; charset=utf-8"),
            )
            blob = self.container.upload_blob(
                f"{base}.json",
                report_json,
                overwrite=True,
                content_settings=ContentSettings(content_type="application/json"),
            )
            return blob.url

        return await asyncio.to_thread(upload)


def make_sink(settings: Settings) -> ReportSink:
    return BlobReportSink(settings) if settings.report_sink == "blob" else LocalReportSink()
