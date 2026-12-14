from pathlib import Path

import pytest

from common.sandbox import PathOutsideWorkspace, relative_to_repo, repo_dir, safe_path


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "repo" / "app").mkdir(parents=True)
    (tmp_path / "repo" / "app" / "x.py").write_text("print(1)\n")
    (tmp_path / "secret.txt").write_text("s3cret")
    return tmp_path


def test_inside_is_allowed(root):
    assert safe_path(root, "repo", "app/x.py") == (root / "repo" / "app" / "x.py").resolve()


@pytest.mark.parametrize(
    "bad",
    [
        "../secret.txt",
        "app/../../secret.txt",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "C:/Windows/win.ini",
        "a\x00b",
    ],
)
def test_traversal_rejected(root, bad):
    with pytest.raises(PathOutsideWorkspace):
        safe_path(root / "repo", bad)


def test_symlink_escape_rejected(root):
    link = root / "repo" / "link"
    try:
        link.symlink_to(root / "secret.txt")
    except OSError:
        pytest.skip("symlinks need extra privileges on this OS")
    with pytest.raises(PathOutsideWorkspace):
        safe_path(root / "repo", "link")


@pytest.mark.parametrize("name", ["..", ".", "a/b", "../x", "", "-rf", "x" * 101])
def test_repo_name_rejected(root, name):
    with pytest.raises(PathOutsideWorkspace):
        repo_dir(root, name)


def test_relative_to_repo(root):
    base = root / "repo"
    assert relative_to_repo(base, base / "app" / "x.py") == "app/x.py"
    assert relative_to_repo(base, "app/x.py") == "app/x.py"
    with pytest.raises(PathOutsideWorkspace):
        relative_to_repo(base, root / "secret.txt")
