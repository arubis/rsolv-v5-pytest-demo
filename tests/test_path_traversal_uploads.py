"""RED test: CWE-22 Path Traversal in app/uploads.read_upload.

Secure property: read_upload() must reject any filename containing path
traversal sequences (e.g. "../") and never return the contents of files
that live outside the uploads/ directory.

The existing uploads/ directory sits at the project root, so
  read_upload("../README.md")
resolves to uploads/../README.md == README.md, which exists.

On vulnerable code this call SUCCEEDS silently — no exception is raised
and the README is returned — so the test FAILS ("DID NOT RAISE").

After a correct fix the function validates the filename and raises an
appropriate exception, making the test PASS.
"""

import pytest
from app.uploads import read_upload


def test_traversal_into_existing_file_is_blocked():
    """read_upload must reject filenames that escape the uploads/ directory.

    README.md exists at the project root; '../README.md' resolves to it
    via  uploads/../README.md. A secure implementation must raise rather
    than silently serve the file.

    RED: vulnerable code opens uploads/../README.md, returns its content,
    and raises nothing — pytest.raises fails with 'DID NOT RAISE'.
    GREEN: fixed code validates the filename and raises, so the test passes.
    """
    with pytest.raises((ValueError, PermissionError, RuntimeError, OSError)):
        read_upload("../README.md")


def test_deep_traversal_is_blocked():
    """Multi-level traversal must also be rejected.

    '../../README.md' resolves to two levels above uploads/ and must be
    blocked the same way as a single-level traversal.
    """
    with pytest.raises((ValueError, PermissionError, RuntimeError, OSError)):
        read_upload("../../README.md")


def test_legitimate_filename_is_still_accepted():
    """A well-formed filename within uploads/ must continue to work.

    This guard ensures the fix does not break normal operation.
    """
    result = read_upload("greeting.txt")
    assert result == "hello\n"
