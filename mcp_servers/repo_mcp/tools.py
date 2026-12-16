"""repo-mcp logic: sandboxed clone, list, read, search and hash. Read-only after clone.

Repository content is untrusted data: nothing here executes it. Git hooks, symlinks and
non-HTTPS protocols are disabled for clones.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
from pathlib import Path
from urllib.parse import urlparse

from common.config import Settings
from common.sandbox import PathOutsideWorkspace, repo_dir, safe_path

REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
MAX_READ_LINES = 400
MAX_SEARCH_RESULTS = 200
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}


class RepoTools:
    def __init__(self, settings: Settings):
        self.s = settings
        self.root = Path(settings.repo_work_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------------- clone
    def clone_repo(self, url: str, ref: str = "main", name: str | None = None) -> dict:
        name = name or _name_from_url(url)
        dest = repo_dir(self.root, name)
        if not REF_RE.match(ref) or ".." in ref:
            raise ValueError(f"invalid ref: {ref!r}")

        local = self._local_source(url)
        if dest.exists():
            shutil.rmtree(dest)
        if local is not None:
            shutil.copytree(local, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS), symlinks=False)
            return {"repo": name, "ref": "local", "commit": None, "files": self._count_files(dest)}

        self._check_remote_url(url)
        dest.mkdir(parents=True)
        env = self._git_env(url)
        base = [
            "git",
            "-c", "core.hooksPath=" + os.devnull,
            "-c", "core.symlinks=false",
            "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always",
        ]  # fmt: skip
        try:
            self._git(base + ["init", "-q"], dest, env)
            self._git(base + ["remote", "add", "origin", url], dest, env)
            self._git(base + ["fetch", "-q", "--depth", "1", "--no-tags", "origin", ref], dest, env)
            self._git(base + ["checkout", "-q", "FETCH_HEAD"], dest, env)
            commit = self._git(base + ["rev-parse", "HEAD"], dest, env).strip()
        except Exception:
            shutil.rmtree(dest, ignore_errors=True)
            raise
        shutil.rmtree(dest / ".git", ignore_errors=True)  # history is not needed for scanning
        return {"repo": name, "ref": ref, "commit": commit, "files": self._count_files(dest)}

    # ---------------------------------------------------------------- read-only tools
    def list_files(self, repo: str, pattern: str = "**/*", max_files: int | None = None) -> dict:
        base = repo_dir(self.root, repo)
        if not base.is_dir():
            raise FileNotFoundError(f"repo not cloned: {repo}")
        limit = min(max_files or self.s.max_files, self.s.max_files)
        files: list[str] = []
        for f in sorted(base.glob(pattern)):
            rel = f.relative_to(base)
            if f.is_file() and not f.is_symlink() and not (set(rel.parts) & SKIP_DIRS):
                files.append(rel.as_posix())
        return {"repo": repo, "total": len(files), "truncated": len(files) > limit, "files": files[:limit]}

    def read_file(self, repo: str, path: str, start: int = 1, end: int = 200) -> dict:
        f = self._file(repo, path)
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, start)
        end = min(max(start, end), start + MAX_READ_LINES - 1, max(len(lines), 1))
        numbered = "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1 : end], start))
        return {"path": path, "start": start, "end": end, "total_lines": len(lines), "content": numbered}

    def search_code(
        self, repo: str, query: str, glob: str = "**/*.py", regex: bool = False, max_results: int = 50
    ) -> dict:
        if not query or len(query) > 200:
            raise ValueError("query must be 1-200 characters")
        pat = re.compile(query if regex else re.escape(query))
        base = repo_dir(self.root, repo)
        limit = min(max_results, MAX_SEARCH_RESULTS)
        hits: list[dict] = []
        for rel in self.list_files(repo, glob)["files"]:
            f = base / rel
            if f.stat().st_size > self.s.max_file_bytes:
                continue
            for no, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if pat.search(line[:2000]):
                    hits.append({"path": rel, "line": no, "text": line.strip()[:300]})
                    if len(hits) >= limit:
                        return {"query": query, "truncated": True, "matches": hits}
        return {"query": query, "truncated": False, "matches": hits}

    def get_file_hash(self, repo: str, path: str) -> dict:
        data = self._file(repo, path).read_bytes()
        return {
            "path": path,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "lines": len(data.decode("utf-8", errors="replace").splitlines()),
        }

    def remove_repo(self, repo: str) -> dict:
        """Delete a cloned workspace (after a scan). Name-checked and confined to the work root."""
        dest = repo_dir(self.root, repo)
        existed = dest.is_dir()
        if existed:
            shutil.rmtree(dest, ignore_errors=True)
        return {"repo": repo, "removed": existed}

    # ---------------------------------------------------------------- helpers
    def _file(self, repo: str, path: str) -> Path:
        f = safe_path(repo_dir(self.root, repo), path)
        if not f.is_file():
            raise FileNotFoundError(f"no such file in {repo}: {path}")
        if f.stat().st_size > self.s.max_file_bytes:
            raise ValueError(f"file larger than MAX_FILE_BYTES ({self.s.max_file_bytes}): {path}")
        return f

    def _count_files(self, base: Path) -> int:
        return sum(1 for f in base.rglob("*") if f.is_file() and not (set(f.parts) & SKIP_DIRS))

    def _local_source(self, url: str) -> Path | None:
        """Dev-only: copy a folder under REPO_LOCAL_SOURCE_ROOT (e.g. the seeded repo)."""
        if urlparse(url).scheme in ("http", "https"):
            return None
        if self.s.upload_enabled:
            up_root = Path(self.s.upload_root).resolve()
            src = Path(url).resolve()
            if src.is_relative_to(up_root):
                if not src.is_dir() or src == up_root:
                    raise PathOutsideWorkspace("unknown upload")
                return src
        if not self.s.repo_allow_local:
            raise ValueError("only https:// URLs are allowed (set REPO_ALLOW_LOCAL=true for local dev)")
        src_root = Path(self.s.repo_local_source_root).resolve()
        src = Path(url.removeprefix("file://")).resolve()
        if not src.is_dir() or not src.is_relative_to(src_root):
            raise PathOutsideWorkspace(f"local source must be a folder under {src_root}")
        return src

    def _check_remote_url(self, url: str) -> None:
        u = urlparse(url)
        allowed = {h.strip().lower() for h in self.s.repo_allowed_hosts.split(",") if h.strip()}
        if u.scheme != "https" or (u.hostname or "").lower() not in allowed:
            raise ValueError(f"clone allowed only over https from: {sorted(allowed)}")
        if u.username or u.password:
            raise ValueError("credentials in the URL are not allowed")

    def _git_env(self, url: str) -> dict[str, str]:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
        token = None
        if urlparse(url).hostname == "github.com":
            from common.github_app import read_token_provider

            token = read_token_provider(self.s)()  # App installation token, read scope only
        if token:
            # Passed through env, not argv, so the token never shows in process listings or logs.
            basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
            env.update(
                GIT_CONFIG_COUNT="1",
                GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {basic}",
            )
        return env

    def _git(self, argv: list[str], cwd: Path, env: dict[str, str]) -> str:
        res = subprocess.run(  # noqa: S603  # nosec B603 - validated url/ref
            argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=self.s.tool_timeout_seconds
        )
        if res.returncode != 0:
            raise RuntimeError(f"git {argv[-2] if len(argv) > 1 else ''} failed: {res.stderr.strip()[:300]}")
        return res.stdout


def _name_from_url(url: str) -> str:
    tail = url.rstrip("/").replace("\\", "/").split("/")[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "-", tail.removesuffix(".git"))[:100] or "repo"
