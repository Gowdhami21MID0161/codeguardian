"""Web UI uploads: a .zip is untrusted; extraction enforces limits and never escapes its folder."""

import io
import stat
import zipfile

import pytest

from common.config import Settings
from common.uploads import UploadRejected, extract_zip


def _zip(entries: dict[str, bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "/etc/passwd")
    return buf.getvalue()


@pytest.fixture
def s(tmp_path) -> Settings:
    return Settings(upload_root=str(tmp_path / "uploads"), max_upload_unpacked_bytes=10_000, _env_file=None)


def test_extracts_and_strips_single_top_folder(s, tmp_path):
    uid, n = extract_zip(_zip({"proj-main/app.py": b"x = 1\n", "proj-main/pkg/a.py": b"y = 2\n"}), s)
    root = tmp_path / "uploads" / uid
    assert n == 2 and (root / "app.py").read_text() == "x = 1\n" and (root / "pkg" / "a.py").exists()


def test_skips_git_and_venv(s, tmp_path):
    uid, n = extract_zip(_zip({"a.py": b"1", ".git/config": b"x", ".venv/x.py": b"y"}), s)
    assert n == 1 and not (tmp_path / "uploads" / uid / ".git").exists()


@pytest.mark.parametrize("name", ["../evil.py", "/abs.py", "a/../../evil.py", "C:/win.py", "..\\evil.py"])
def test_rejects_path_traversal(s, tmp_path, name):
    with pytest.raises(UploadRejected):
        extract_zip(_zip({"ok.py": b"1", name: b"2"}), s)
    assert not any((tmp_path / "uploads").glob("up-*/*"))  # nothing left behind
    assert not (tmp_path / "evil.py").exists()


def test_rejects_symlink(s):
    with pytest.raises(UploadRejected, match="symlink"):
        extract_zip(_zip({"a.py": b"1"}, symlink="link"), s)


def test_rejects_zip_bomb_and_junk(s):
    with pytest.raises(UploadRejected, match="unpacks"):
        extract_zip(_zip({"big.txt": b"0" * 20_000}), s)
    with pytest.raises(UploadRejected, match="valid"):
        extract_zip(b"not a zip", s)
    with pytest.raises(UploadRejected, match="no files"):
        extract_zip(_zip({}), s)
