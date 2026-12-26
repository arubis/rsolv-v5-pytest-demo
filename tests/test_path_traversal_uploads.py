import pytest
from pathlib import Path
from app.uploads import read_upload


@pytest.fixture()
def sandbox(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (tmp_path / "outside.txt").touch()
    monkeypatch.chdir(tmp_path)


def test_traversal_raises(sandbox):
    with pytest.raises(Exception):
        read_upload("../outside.txt")
