"""Safe extraction of an uploaded .zip of source code (web UI).

The archive is untrusted. Rules: size and entry-count limits (compressed and unpacked), no absolute
paths, no `..`, no drive letters, no symlinks or special files, nothing is executed. A violation
raises UploadRejected and leaves nothing behind.
"""

from __future__ import annotations

import io
import shutil
import stat
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from common.config import Settings

UPLOAD_ID = r"^up-[0-9a-f]{12}$"
SKIP_PARTS = {".git", "__MACOSX", "node_modules", ".venv", "venv", "__pycache__"}


class UploadRejected(ValueError):
    pass


def _safe_name(name: str) -> PurePosixPath | None:
    """Relative POSIX path inside the archive, or None for entries to skip. Raises on unsafe names."""
    name = name.replace("\\", "/")
    p = PurePosixPath(name)
    if name.startswith("/") or (p.parts and ":" in p.parts[0]) or ".." in p.parts:
        raise UploadRejected(f"unsafe path in archive: {name[:120]!r}")
    if not p.parts or set(p.parts) & SKIP_PARTS:
        return None
    return p


def extract_zip(data: bytes, s: Settings) -> tuple[str, int]:
    """Extract into <upload_root>/<upload id>/ -> (upload id, files written)."""
    if len(data) > s.max_upload_bytes:
        raise UploadRejected(f"archive larger than {s.max_upload_bytes // 1_000_000} MB")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise UploadRejected("not a valid .zip file") from e
    infos = zf.infolist()
    if len(infos) > s.max_upload_entries:
        raise UploadRejected(f"archive has more than {s.max_upload_entries} entries")
    if sum(i.file_size for i in infos) > s.max_upload_unpacked_bytes:
        raise UploadRejected(f"archive unpacks to more than {s.max_upload_unpacked_bytes // 1_000_000} MB")

    plan: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
    for info in infos:
        mode = info.external_attr >> 16
        if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise UploadRejected(f"symlinks and special files are not allowed: {info.filename[:120]!r}")
        if info.flag_bits & 0x1:
            raise UploadRejected("encrypted archives are not supported")
        rel = _safe_name(info.filename)
        if rel is not None and not info.is_dir():
            plan.append((info, rel))
    if not plan:
        raise UploadRejected("archive contains no files")

    # One wrapping folder (GitHub "Download ZIP" style) is stripped so paths match the repository.
    tops = {rel.parts[0] for _, rel in plan}
    strip = len(tops) == 1 and all(len(rel.parts) > 1 for _, rel in plan)

    upload_id = f"up-{uuid.uuid4().hex[:12]}"
    root = Path(s.upload_root).resolve()
    dest = (root / upload_id).resolve()
    dest.mkdir(parents=True)
    written = 0
    total = 0
    try:
        for info, rel in plan:
            parts = rel.parts[1:] if strip else rel.parts
            target = dest.joinpath(*parts).resolve()
            if not target.is_relative_to(dest):
                raise UploadRejected(f"unsafe path in archive: {info.filename[:120]!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                while chunk := src.read(1 << 16):  # the header size can lie: count real bytes
                    total += len(chunk)
                    if total > s.max_upload_unpacked_bytes:
                        raise UploadRejected("archive unpacks to more than the allowed size")
                    out.write(chunk)
            written += 1
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return upload_id, written
