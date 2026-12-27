"""RED test — CWE-22 Path Traversal in app/uploads.py

Security property: read_upload() must reject filenames that escape uploads/.
"""
import pathlib
import pytest
from app.uploads import read_upload


def test_read_upload_raises_on_traversal(tmp_path, monkeypatch):
    """Supplying a filename with ../ must raise an error, not return content.

    Layout under tmp_path:
        uploads/public.txt    <- legitimate
        secret.txt            <- outside uploads, reachable via ../

    With cwd=tmp_path the vulnerable call becomes:
        uploads/ + ../secret.txt  =>  secret.txt  (escapes the directory)

    Secure behaviour: raise an exception before any file outside uploads/ is
    read.  On vulnerable code no exception is raised and pytest.raises fails,
    proving the traversal is unguarded (RED).
    """
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "public.txt").write_text("safe\n")
    (tmp_path / "secret.txt").write_text("sensitive data\n")

    monkeypatch.chdir(tmp_path)

    with pytest.raises(Exception):
        read_upload("../secret.txt")
