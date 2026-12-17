"""RED test — CWE-22 path traversal in app/uploads.py

Secure property: read_upload() must reject filenames that contain path
traversal sequences before attempting any filesystem access.  It should
raise a ValueError (or similar explicit refusal) rather than blindly
concatenating the input and delegating the error to the OS.

On the VULNERABLE code the function does no validation, so:
  - If the traversal target exists on disk  → returns its contents (leak).
  - If the traversal target is absent       → raises FileNotFoundError
                                              (proving it tried the path).
Neither outcome matches the expected ValueError, so pytest.raises(ValueError)
FAILS — that failure is the RED signal proving the traversal is real.
"""

import pytest

from app.uploads import read_upload

TRAVERSAL_PAYLOADS = [
    "../etc/passwd",
    "../../secret.txt",
    "subdir/../../outside.txt",
    "../uploads/../secret.txt",
]


@pytest.mark.parametrize("payload", TRAVERSAL_PAYLOADS)
def test_read_upload_raises_on_path_traversal_payload(payload):
    """
    Secure behaviour: read_upload() must reject traversal filenames with a
    ValueError (or subclass) *before* touching the filesystem.

    RED (fails on vulnerable code): the function raises FileNotFoundError
    (it attempted the traversal path and the OS reported no such file) or
    succeeds entirely (the target existed and its contents were returned).
    Either way pytest.raises(ValueError) is not satisfied → test FAILS.

    GREEN (passes after fix): sanitisation or rejection raises ValueError
    so pytest.raises(ValueError) is satisfied → test PASSES.
    """
    with pytest.raises(ValueError):
        read_upload(payload)


def test_read_upload_does_not_return_content_for_traversal_payload():
    """
    Property-level assertion: a traversal payload must not silently succeed
    and return file contents.  read_upload() should raise an exception —
    any exception — rather than returning a string.

    RED (fails on vulnerable code): when the traversal target happens to
    exist, read_upload() returns its contents instead of raising.  We use
    '../../etc/passwd' because /etc/passwd is present on every POSIX host
    and is two levels above the assumed 'uploads/' working directory.
    If the traversal is blocked, any exception is acceptable; if it
    proceeds and returns content, the assert-never-returns assertion fails.
    """
    payload = "../../etc/passwd"
    result = None
    raised = False
    try:
        result = read_upload(payload)
    except Exception:
        raised = True

    assert raised, (
        f"read_upload({payload!r}) returned content instead of raising — "
        "path traversal allowed reading a file outside the uploads directory. "
        f"Returned value starts with: {str(result)[:80]!r}"
    )
