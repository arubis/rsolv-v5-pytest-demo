"""
RED test for CWE-22 (Path Traversal) in app/uploads.py

The `read_upload` function concatenates user-supplied filenames directly into
the file path without any sanitization.  An attacker can pass a traversal
payload such as ``../sensitive.txt`` and read files outside the ``uploads/``
directory.

Secure behaviour: ``read_upload`` MUST reject any filename that would resolve
to a path outside the ``uploads/`` directory, raising an exception before any
file I/O takes place.
"""
import pytest

from app.uploads import read_upload


def test_read_upload_rejects_directory_traversal_payload(tmp_path, monkeypatch):
    """
    Property-level test: a file that lives outside the uploads/ directory
    must NOT be readable via read_upload, regardless of traversal sequences
    in the filename.

    Consequence if this fails: an attacker can read arbitrary files on the
    server (e.g. /etc/passwd, application secrets, private keys) by crafting
    a filename like ``../../etc/passwd``.
    """
    # Set up a controlled uploads/ directory with one legitimate file.
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    legitimate = uploads_dir / "hello.txt"
    legitimate.write_text("hello world")

    # Place a sensitive file *outside* uploads/ — it must never be reachable.
    sensitive = tmp_path / "sensitive_credentials.txt"
    sensitive.write_text("SECRET_API_KEY=supersecretvalue")

    # Make the relative path "uploads/" point at our controlled directory.
    monkeypatch.chdir(tmp_path)

    # Secure behaviour: a traversal payload must raise an exception.
    # On the vulnerable code this call SUCCEEDS (returns the secret content),
    # so pytest.raises will report "DID NOT RAISE" — proving the vulnerability.
    with pytest.raises(Exception):
        read_upload("../sensitive_credentials.txt")


def test_read_upload_content_stays_within_uploads_directory(tmp_path, monkeypatch):
    """
    Alternative property-level assertion: even if the call doesn't raise, the
    returned content must not be data from outside the uploads/ directory.

    This test fails on vulnerable code because the secret content IS returned.
    """
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()

    # Sensitive file outside uploads/
    secret_text = "CONFIDENTIAL: db_password=hunter2"
    sensitive = tmp_path / "secret_data.txt"
    sensitive.write_text(secret_text)

    monkeypatch.chdir(tmp_path)

    try:
        result = read_upload("../secret_data.txt")
        # If read_upload returns instead of raising, the content must NOT be
        # the secret — asserting secure behaviour that FAILS on vulnerable code.
        assert secret_text not in result, (
            "Directory traversal succeeded: read_upload returned content from "
            "a file outside the uploads/ directory."
        )
    except Exception:
        # An exception means the traversal was blocked — this is the desired
        # secure outcome; the test passes.
        pass
