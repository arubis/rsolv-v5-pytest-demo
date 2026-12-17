"""
RED test for CWE-22 path traversal in app/uploads.read_upload().

The function concatenates the caller-supplied filename directly onto the
"uploads/" prefix without any sanitization, allowing "../" sequences to
escape the uploads directory.

Secure behaviour: read_upload() must raise an exception whenever the filename
would resolve outside the uploads/ directory.

This test FAILS on the current vulnerable code because the traversal succeeds
and returns content instead of raising an exception.
"""
import os
import pathlib
import pytest


TRAVERSAL_PAYLOADS = [
    "../outside.txt",
    "subdir/../../outside.txt",
]


def _build_tree(base: pathlib.Path) -> None:
    """Create uploads/ and a file one level above it."""
    uploads = base / "uploads"
    uploads.mkdir()
    (uploads / "legit.txt").write_text("hello")
    (uploads / "subdir").mkdir()
    # file that must NEVER be reachable via traversal
    (base / "outside.txt").write_text("confidential")


class TestReadUploadPathTraversal:

    @pytest.mark.parametrize("payload", TRAVERSAL_PAYLOADS)
    def test_traversal_payload_is_rejected(self, tmp_path, monkeypatch, payload):
        """
        Secure property: a payload that escapes uploads/ must be rejected
        with an exception, not silently served.

        On vulnerable code 'uploads/' + '../outside.txt' resolves to
        'outside.txt' which exists → content is returned → pytest.raises
        fails → RED (proves the vulnerability).
        """
        _build_tree(tmp_path)
        monkeypatch.chdir(tmp_path)

        from app.uploads import read_upload

        with pytest.raises(Exception):
            result = read_upload(payload)
            pytest.fail(
                f"Path traversal succeeded for payload {payload!r}: "
                f"read_upload returned {result!r} without raising an exception."
            )

    def test_legitimate_filename_works(self, tmp_path, monkeypatch):
        """Sanity check: a plain filename inside uploads/ must still succeed."""
        _build_tree(tmp_path)
        monkeypatch.chdir(tmp_path)

        from app.uploads import read_upload

        content = read_upload("legit.txt")
        assert content == "hello"
