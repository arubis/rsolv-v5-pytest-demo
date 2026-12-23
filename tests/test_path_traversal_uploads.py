"""RED test: proves CWE-22 path traversal in app/uploads.py read_upload().

Secure property: read_upload() must ONLY serve files inside the uploads/
directory. A filename that escapes that directory (e.g. "../secret.txt")
should raise an exception, NOT return the file's contents.

This test FAILS on the current vulnerable code because read_upload() simply
concatenates the user-supplied filename onto "uploads/" with no validation,
allowing the caller to read arbitrary files on the filesystem.
"""

import os
import pytest

from app.uploads import read_upload


def test_read_upload_cannot_traverse_outside_uploads_directory(tmp_path, monkeypatch):
    """Files outside the uploads/ directory must NOT be accessible via ../traversal."""

    # Set up a controlled working directory so we own every path in play.
    monkeypatch.chdir(tmp_path)

    # Create a legitimate uploads/ directory with a benign file.
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "public.txt").write_text("public content")

    # Create a SECRET file one level ABOVE uploads/ — it must never be readable
    # through read_upload().
    secret_file = tmp_path / "secret.txt"
    secret_text = "TOP SECRET: should never be accessible via read_upload"
    secret_file.write_text(secret_text)

    # A path-traversal payload that escapes the uploads/ directory.
    traversal_payload = "../secret.txt"

    # SECURE BEHAVIOR: read_upload() should raise an exception when asked to
    # serve a file outside uploads/.  On the current vulnerable code this
    # assertion FAILS — no exception is raised and the secret is returned.
    with pytest.raises(Exception):
        read_upload(traversal_payload)


def test_read_upload_returned_content_is_confined_to_uploads_directory(tmp_path, monkeypatch):
    """Even if read_upload() doesn't raise, the returned content must come
    from within uploads/, never from an ancestor directory."""

    monkeypatch.chdir(tmp_path)

    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "public.txt").write_text("public content")

    secret_text = "CONFIDENTIAL: parent-directory secret"
    (tmp_path / "secret.txt").write_text(secret_text)

    # Attempt the traversal — capture the result if no exception is raised.
    try:
        result = read_upload("../secret.txt")
    except Exception:
        # An exception is the correct secure outcome; test passes.
        return

    # If we reach here, no exception was raised.  Assert the returned content
    # is NOT the secret from outside uploads/.  This assertion FAILS on the
    # vulnerable code because the secret is returned verbatim.
    assert result != secret_text, (
        "Path traversal succeeded: read_upload('../secret.txt') returned "
        "content from outside the uploads/ directory."
    )
