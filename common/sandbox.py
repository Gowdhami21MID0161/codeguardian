"""Workspace sandbox: every file a tool touches must resolve inside the workspace root.

Rule 7 (path safety): reject absolute paths, '..' escapes, drive letters and symlinks that
point outside the root. Used by repo-mcp, analysis-mcp and the validators.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class PathOutsideWorkspace(ValueError):
    """Raised when a requested path would escape the workspace."""


def safe_path(root: Path, *parts: str) -> Path:
    """Join parts onto root and guarantee the result stays inside root (after resolving symlinks)."""
    root = root.resolve()
    for part in parts:
        if "\x00" in part:
            raise PathOutsideWorkspace("null byte in path")
        norm = part.replace("\\", "/")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
            raise PathOutsideWorkspace(f"absolute path not allowed: {part!r}")
    candidate = root.joinpath(*parts).resolve()
    if candidate != root and not candidate.is_relative_to(root):
        raise PathOutsideWorkspace("path outside workspace")
    return candidate


def repo_dir(work_root: Path, repo: str) -> Path:
    """Directory of a cloned repo inside the workspace. `repo` is a simple name, not a path."""
    if not REPO_NAME_RE.match(repo) or repo in {".", ".."}:
        raise PathOutsideWorkspace(f"invalid repo name: {repo!r}")
    return safe_path(work_root, repo)


def relative_to_repo(repo_root: Path, file_path: str | Path) -> str:
    """Normalise a tool-reported path (absolute or relative to cwd/repo) to a repo-relative POSIX path."""
    p = Path(file_path)
    if not p.is_absolute():
        p = (repo_root / p) if (repo_root / p).exists() else Path.cwd() / p
    p = p.resolve()
    root = repo_root.resolve()
    if not p.is_relative_to(root):
        raise PathOutsideWorkspace(f"tool reported a path outside the repo: {file_path}")
    return p.relative_to(root).as_posix()
