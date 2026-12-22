"""RED test: CWE-22 path traversal in read_upload (app/uploads.py).

Security property: read_upload must reject filenames that contain path-traversal
sequences. Callers must not be able to escape the uploads/ directory.

This test FAILS on the vulnerable code (the traversal silently succeeds)
and PASSES after a fix that sanitises or rejects the filename.
"""

import pytest

from app.uploads import read_upload


def test_read_upload_rejects_traversal_payload(tmp_path, monkeypatch):
    """Supplying '../secret.txt' must raise an exception, not silently read it."""
    # Arrange: build an isolated tree so the traversal target actually exists.
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "legit.txt").write_text("ok")

    outside = tmp_path / "secret.txt"
    outside.write_text("classified")

    monkeypatch.chdir(tmp_path)

    # Assert: a path-traversal payload must be rejected.
    # On vulnerable code read_upload("../secret.txt") succeeds → no exception → FAIL.
    # On fixed code it raises ValueError / PermissionError / similar → PASS.
    with pytest.raises(Exception):
        read_upload("../secret.txt")
