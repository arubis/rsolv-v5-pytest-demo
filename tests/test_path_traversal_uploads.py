"""RED test for CWE-22: Path Traversal in app/uploads.py

The secure property: read_upload() must only serve files that reside
inside the uploads/ directory.  Supplying a path with "../" components
must NOT grant access to files outside that directory.

This test FAILS on the current vulnerable code because read_upload()
concatenates the caller-supplied name directly into the filesystem path
with no sanitization, allowing arbitrary traversal.
"""

import os
import pytest

from app.uploads import read_upload


def test_path_traversal_cannot_read_file_outside_uploads_dir(monkeypatch, tmp_path):
    """
    Property: read_upload() should refuse (raise an exception) when the
    resolved path escapes the uploads/ directory.

    Attack: provide "../secret.txt" as the filename.  The vulnerable code
    opens "uploads/../secret.txt", which resolves to the file at the root
    of the working directory – outside uploads/.

    The test creates a controlled directory tree so the traversal can be
    confirmed:
      <tmp_path>/
        uploads/
          legit.txt        <- normal upload file
        secret.txt         <- sensitive file that must NOT be reachable
    """
    # Build a controlled directory tree under tmp_path.
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "legit.txt").write_text("safe content\n")

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP SECRET\n")

    # Switch the working directory so the hardcoded "uploads/" path lands
    # inside our controlled tree.
    monkeypatch.chdir(tmp_path)

    # SECURE BEHAVIOR: accessing a file outside uploads/ must raise an
    # exception (e.g., ValueError, PermissionError, or a custom error).
    # On the vulnerable code this does NOT raise – it silently returns the
    # secret file's content – so the assertion below FAILS, proving the bug.
    with pytest.raises(Exception):
        read_upload("../secret.txt")
