"""RED test for CWE-22: path traversal in read_upload (app/uploads.py).

Security property: read_upload must not let callers escape the uploads/
directory by embedding traversal sequences in the filename argument.
"""
import os
import pytest

from app.uploads import read_upload


UPLOADS_BASE_DIR = "uploads"


def test_traversal_sequence_does_not_escape_uploads_directory(tmp_path, monkeypatch):
    """Supplying '../secret.txt' must NOT return content from outside uploads/.

    A secure implementation rejects the filename before accessing the
    filesystem (raises an exception).  On the vulnerable code the concatenated
    path resolves outside the allowed root and succeeds silently — so
    pytest.raises() fails, proving the vulnerability.
    """
    # Arrange: set up a controlled directory tree
    uploads_dir = tmp_path / UPLOADS_BASE_DIR
    uploads_dir.mkdir()

    secret_sentinel = "SENTINEL_OUTSIDE_UPLOADS_BOUNDARY"
    (tmp_path / "secret.txt").write_text(secret_sentinel)

    # Make all relative paths in the module resolve under tmp_path
    monkeypatch.chdir(tmp_path)

    # Act + Assert: secure behaviour MUST raise, refusing to escape uploads/
    with pytest.raises(Exception):
        read_upload("../secret.txt")


def test_subdir_nested_traversal_does_not_escape_uploads_directory(tmp_path, monkeypatch):
    """'subdir/../../secret' must also be rejected — it escapes uploads/."""
    uploads_dir = tmp_path / UPLOADS_BASE_DIR
    uploads_dir.mkdir()
    (uploads_dir / "subdir").mkdir()

    # Create a secret file ONE LEVEL above uploads/, reachable via subdir/../../
    secret_sentinel = "SENTINEL_OUTSIDE_UPLOADS_NESTED"
    (tmp_path / "nested_secret.txt").write_text(secret_sentinel)

    # Make all relative paths in the module resolve under tmp_path
    monkeypatch.chdir(tmp_path)

    # 'uploads/subdir/../../nested_secret.txt' normalises to
    # 'nested_secret.txt', which is OUTSIDE the uploads/ root.
    # Secure code must raise; vulnerable code silently reads it.
    with pytest.raises(Exception):
        read_upload("subdir/../../nested_secret.txt")
