"""analysis-mcp logic: run static analysers on a cloned repo and normalise output to Finding JSON.

Never executes repository code. Repository-supplied configuration and inline suppressions
(# nosec, # nosemgrep, # noqa, .gitleaks.toml, .bandit) are ignored: the repo is untrusted.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
from collections.abc import Callable
from functools import cache
from pathlib import Path

from common.config import Settings
from common.models import Finding
from common.sandbox import repo_dir

from .normalisers import bandit, gitleaks, pip_audit, ruff, semgrep

CONFIG_DIR = Path(__file__).parent / "config"
EXCLUDE_DIRS = [".git", "node_modules", ".venv", "venv", "__pycache__"]


class ToolFailed(RuntimeError):
    pass


@cache
def _exe(name: str, configured: str | None = None, tools_dir: str | None = None) -> str:
    """Find a CLI: explicit path, then ANALYSIS_TOOLS_DIR, then next to this interpreter, then PATH."""
    candidates = [configured] if configured and configured != name else []
    for d in (tools_dir, str(Path(sys.executable).parent)):
        if d:
            candidates += [str(Path(d) / f"{name}.exe"), str(Path(d) / name)]
    candidates.append(shutil.which(name) or "")
    for c in candidates:
        if c and Path(c).is_file():
            return c
    raise ToolFailed(
        f"{name} is not installed (set ANALYSIS_TOOLS_DIR or install it in the analysis container)"
    )


class AnalysisTools:
    def __init__(self, settings: Settings):
        self.s = settings
        self.root = Path(settings.repo_work_root).resolve()

    def _x(self, name: str, configured: str | None = None) -> str:
        return _exe(name, configured, self.s.analysis_tools_dir)

    # ---------------------------------------------------------------- tools
    def run_bandit(self, repo: str) -> dict:
        def go(base: Path):
            argv = [self._x("bandit"), "-r", ".", "-f", "json", "-q", "--exit-zero", "--ignore-nosec"]
            argv += ["--ini", str(CONFIG_DIR / "bandit.ini"), "-x", ",".join(f"./{d}" for d in EXCLUDE_DIRS)]
            return bandit.normalise(json.loads(self._run(argv, base, ok=(0,))), base)

        return self._wrap("bandit", repo, go)

    def run_semgrep(self, repo: str, config: str | None = None) -> dict:
        def go(base: Path):
            argv = [self._x("semgrep"), "scan", "--config", config or self.s.semgrep_config, "--json"]
            # --no-git-ignore: a repo's (untrusted) ignore files must not hide code from the scan
            argv += [
                "--metrics=off",
                "--disable-version-check",
                "--disable-nosem",
                "--no-git-ignore",
                "--quiet",
            ]
            for d in EXCLUDE_DIRS:
                argv += ["--exclude", d]
            raw = json.loads(self._run(argv + ["."], base, ok=(0, 1)))
            scanned = len((raw.get("paths") or {}).get("scanned") or [])
            has_code = any(
                p for p in base.rglob("*.py") if not (set(p.relative_to(base).parts) & set(EXCLUDE_DIRS))
            )
            if scanned == 0 and has_code:
                # "0 findings" because nothing was scanned must never look like a clean result
                raise ToolFailed("semgrep scanned 0 files although the repo contains Python code")
            return semgrep.normalise(raw, base)

        return self._wrap("semgrep", repo, go)

    def run_dependency_audit(self, repo: str) -> dict:
        def go(base: Path):
            reqs = sorted(
                p
                for p in base.rglob("requirements*.txt")
                if not (set(p.relative_to(base).parts) & set(EXCLUDE_DIRS))
            )
            findings: list[Finding] = []
            errors: list[str] = []
            if not reqs:
                errors.append("no requirements*.txt found; dependency audit skipped")
            for req in reqs[:10]:
                rel = req.relative_to(base).as_posix()
                # --no-deps --disable-pip: audit the pinned list only, never install (= execute) packages
                argv = [self._x("pip-audit"), "-r", rel, "--no-deps", "--disable-pip", "-f", "json"]
                argv += ["--progress-spinner", "off"]
                try:
                    out = self._run(argv, base, ok=(0, 1))
                except ToolFailed as e:
                    errors.append(f"{rel}: {e}")
                    continue
                try:
                    data = json.loads(out)
                except json.JSONDecodeError:
                    # e.g. an unpinned requirement: pip-audit refuses it in --no-deps mode (nothing is
                    # installed). Fail closed with a clear reason instead of a JSON error.
                    errors.append(f"{rel}: pip-audit gave no report (unpinned requirements?)")
                    continue
                f, e = pip_audit.normalise(data, base, rel)
                findings += f
                errors += e
            return findings, errors

        return self._wrap("pip-audit", repo, go)

    def run_secret_scan(self, repo: str) -> dict:
        def go(base: Path):
            with tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "gitleaks.json"
                argv = [
                    self._x("gitleaks", self.s.gitleaks_bin),
                    "dir",
                    ".",
                    "--no-banner",
                    "--exit-code",
                    "0",
                ]
                argv += ["--config", str(CONFIG_DIR / "gitleaks.toml"), "--log-level", "error"]
                argv += ["--report-format", "json", "--report-path", str(report)]
                self._run(argv, base, ok=(0,))
                if not report.is_file():
                    raise ToolFailed("gitleaks produced no report")
                raw = json.loads(report.read_text(encoding="utf-8") or "[]")
            return gitleaks.normalise(raw, base)

        return self._wrap("gitleaks", repo, go)

    def run_linter(self, repo: str) -> dict:
        def go(base: Path):
            argv = [self._x("ruff"), "check", ".", "--isolated", "--ignore-noqa", "--no-cache", "--exit-zero"]
            argv += ["--no-respect-gitignore"]
            argv += ["--select", ruff.SELECT, "--output-format", "json"]
            return ruff.normalise(json.loads(self._run(argv, base, ok=(0,))), base)

        return self._wrap("ruff", repo, go)

    def run_all(self, repo: str) -> dict:
        """Run every analyser; a failed tool is reported (ok=false) so callers can fail closed."""
        results = [
            self.run_semgrep(repo),
            self.run_bandit(repo),
            self.run_dependency_audit(repo),
            self.run_secret_scan(repo),
            self.run_linter(repo),
        ]
        return {
            "repo": repo,
            "ok": all(r["ok"] for r in results),
            "count": sum(r["count"] for r in results),
            "by_tool": {
                r["tool"]: {"ok": r["ok"], "count": r["count"], "errors": r["errors"]} for r in results
            },
            "findings": [f for r in results for f in r["findings"]],
        }

    # ---------------------------------------------------------------- helpers
    def _wrap(self, tool: str, repo: str, fn: Callable[[Path], tuple[list[Finding], list[str]]]) -> dict:
        base = repo_dir(self.root, repo)
        if not base.is_dir():
            raise FileNotFoundError(f"repo not cloned: {repo}")
        try:
            findings, errors = fn(base)
            ok = True
        except (ToolFailed, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as e:
            findings, errors, ok = [], [f"{tool} failed: {e}"[:500]], False
        return {
            "tool": tool,
            "repo": repo,
            "ok": ok,
            "count": len(findings),
            "errors": errors,
            "findings": [f.model_dump(mode="json") for f in findings],
        }

    def _run(self, argv: list[str], cwd: Path, ok: tuple[int, ...]) -> str:
        res = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=self.s.tool_timeout_seconds,
            env=_tool_env(),
        )
        if res.returncode not in ok:
            raise ToolFailed(f"exit {res.returncode}: {(res.stderr or res.stdout).strip()[-400:]}")
        return res.stdout


def _tool_env() -> dict[str, str]:
    import os

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GITHUB_", "AZURE_", "AOAI_"))}
    env.update(PYTHONIOENCODING="utf-8", PYTHONUTF8="1", SEMGREP_SEND_METRICS="off")
    return env
