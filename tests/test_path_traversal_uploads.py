"""RED test — CWE-22: Path traversal in read_upload (app/uploads.py).

Secure property: read_upload() must never serve files that live outside
the uploads/ directory.  Any filename that contains '..' sequences must
be rejected (raise an exception) before the filesystem is accessed.

These tests FAIL on the vulnerable code (the traversal is not rejected)
and must PASS after the fix is applied.
"""

import pytest
from app.uploads import read_upload


def test_single_dotdot_traversal_raises_exception(tmp_path, monkeypatch):
    """'../secret.txt' must be rejected; reading outside uploads/ is not allowed.

    Setup:
      tmp_path/
        uploads/        <- uploads root; read_upload works relative to here
        secret.txt      <- sensitive file one level above uploads/

    With a secure implementation read_upload('../secret.txt') raises an
    exception.  On the vulnerable code it silently returns the file's
    content, so pytest.raises fails and the RED test is proven.
    """
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "safe.txt").write_text("safe content")

    # Place a file at the same level as uploads/ (not inside it).
    # 'uploads/../secret.txt' resolves to this file.
    (tmp_path / "secret.txt").write_text("top secret")

    # Make read_upload's relative "uploads/" path point at our tmp_path.
    monkeypatch.chdir(tmp_path)

    with pytest.raises(Exception):
        read_upload("../secret.txt")


def test_nested_dotdot_traversal_raises_exception(tmp_path, monkeypatch):
    """'subdir/../../secret.txt' must be rejected — deeper traversal is still traversal."""
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "subdir").mkdir()

    (tmp_path / "secret.txt").write_text("top secret")

    monkeypatch.chdir(tmp_path)

    with pytest.raises(Exception):
        read_upload("subdir/../../secret.txt")


def test_traversal_with_real_subdir_raises_exception(tmp_path, monkeypatch):
    """Traversal through an existing subdir must still be rejected.

    Setup:
      tmp_path/
        uploads/
          real_subdir/    <- actually exists in the filesystem
        secret.txt        <- outside uploads/

    'real_subdir/../../secret.txt' resolves to tmp_path/secret.txt (outside uploads/).
    Secure code rejects this; the vulnerable code returns the content without raising.
    """
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    # Create the intermediate directory so the OS can traverse through it.
    (uploads_dir / "real_subdir").mkdir()

    (tmp_path / "secret.txt").write_text("top secret")

    monkeypatch.chdir(tmp_path)

    # 'real_subdir/../../secret.txt' resolves to:
    #   uploads/real_subdir/../../secret.txt  =  secret.txt (at tmp_path level)
    with pytest.raises(Exception):
        read_upload("real_subdir/../../secret.txt")
