"""RED test for CWE-22 path traversal in app/uploads.py (GitHub issue #41).

Secure property: read_upload() must reject any filename that contains
directory traversal sequences, raising a ValueError rather than opening a
file outside the uploads/ directory.
"""

import pytest
from app.uploads import read_upload


def test_read_upload_raises_on_dotdot_traversal():
    """read_upload() must raise ValueError for a filename with '..' sequences.

    Secure behaviour  : raise ValueError before touching the filesystem.
    Vulnerable behaviour: silently reads whatever path results from the
    concatenation (uploads/../app/uploads.py = app/uploads.py which exists),
    so no exception is raised and this assertion FAILS.
    """
    with pytest.raises(ValueError):
        read_upload("../app/uploads.py")


def test_read_upload_raises_on_readme_traversal():
    """read_upload() must reject a traversal that reaches the project root."""
    with pytest.raises(ValueError):
        read_upload("../README.md")
