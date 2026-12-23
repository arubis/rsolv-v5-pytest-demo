import os
import pytest
from unittest.mock import patch, MagicMock

from app.uploads import read_upload

BASE_DIR = os.path.realpath("uploads")

TRAVERSAL_PAYLOADS = [
    '../../../etc/passwd',
    'subdir/../../etc/shadow',
]


@pytest.fixture
def captured_paths():
    return []


@pytest.fixture
def mock_filesystem(captured_paths):
    fake_file = MagicMock()
    fake_file.__enter__ = MagicMock(return_value=fake_file)
    fake_file.__exit__ = MagicMock(return_value=False)

    def side_effect(path, *args, **kwargs):
        captured_paths.append(str(path))
        return fake_file

    mock_open = MagicMock(side_effect=side_effect)
    with patch('builtins.open', mock_open), \
         patch('os.path.exists', return_value=True), \
         patch('os.path.isfile', return_value=True):
        yield mock_open


class TestPathTraversalUploads:

    @pytest.fixture(autouse=True)
    def _setup(self, mock_filesystem, captured_paths):
        self.captured = captured_paths

    def _call_for_all_payloads(self):
        for payload in TRAVERSAL_PAYLOADS:
            try:
                read_upload(payload)
            except (ValueError, PermissionError, FileNotFoundError):
                pass

    def test_traversal_paths_do_not_escape_base_directory(self):
        self._call_for_all_payloads()

        for accessed_path in self.captured:
            resolved = os.path.realpath(os.path.abspath(accessed_path))
            assert resolved.startswith(BASE_DIR), (
                f"Path traversal escaped base dir: {accessed_path!r} resolved to {resolved}"
            )
