from pathlib import Path

import pytest

from common.config import Settings
from common.sandbox import PathOutsideWorkspace
from mcp_servers.repo_mcp.tools import RepoTools

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def tools(tmp_path) -> RepoTools:
    s = Settings(
        _env_file=None,
        repo_work_root=str(tmp_path / "work"),
        repo_allow_local=True,
        repo_local_source_root=str(ROOT / "evaluation"),
    )
    t = RepoTools(s)
    t.clone_repo(str(ROOT / "evaluation" / "seeded_repo"), name="seeded")
    return t


def test_list_files(tools):
    files = tools.list_files("seeded", "**/*.py")["files"]
    assert "app/db/users.py" in files and all(not f.startswith(".git") for f in files)


def test_read_file_numbered_range(tools):
    r = tools.read_file("seeded", "app/db/users.py", 15, 16)
    assert r["content"].splitlines()[0].startswith("15: ")
    assert "SELECT * FROM users" in r["content"]
    assert r["total_lines"] >= 54


def test_read_file_caps_range(tools):
    r = tools.read_file("seeded", "app/db/users.py", 50, 10_000)
    assert r["end"] == r["total_lines"]


@pytest.mark.parametrize("path", ["../../../pyproject.toml", "/etc/passwd", "C:/Windows/win.ini"])
def test_read_file_rejects_traversal(tools, path):
    with pytest.raises(PathOutsideWorkspace):
        tools.read_file("seeded", path)


def test_search_and_hash(tools):
    hits = tools.search_code("seeded", "shell=True")["matches"]
    assert hits == [{"path": "app/utils/system.py", "line": 13, "text": hits[0]["text"]}]
    h = tools.get_file_hash("seeded", "app/utils/system.py")
    assert len(h["sha256"]) == 64 and h["lines"] == 19


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/org/repo",  # not https
        "https://evil.example.com/org/repo",  # host not allowed
        "https://user:pass@github.com/org/repo",  # credentials in URL
        "ssh://git@github.com/org/repo",
    ],
)
def test_clone_rejects_bad_urls(tools, url):
    with pytest.raises(ValueError):
        tools.clone_repo(url, "main", name="x")


@pytest.mark.parametrize("ref", ["--upload-pack=touch /tmp/pwn", "-x", "main..evil", "a b"])
def test_clone_rejects_option_injection_in_ref(tools, ref):
    with pytest.raises(ValueError):
        tools.clone_repo("https://github.com/org/repo", ref, name="x")


def test_local_sources_disabled_by_default(tmp_path):
    t = RepoTools(Settings(_env_file=None, repo_work_root=str(tmp_path / "w")))
    with pytest.raises(ValueError):
        t.clone_repo(str(ROOT / "evaluation" / "seeded_repo"), name="s")


def test_local_source_outside_allowed_root(tools):
    with pytest.raises(PathOutsideWorkspace):
        tools.clone_repo(str(ROOT / "common"), name="c")
