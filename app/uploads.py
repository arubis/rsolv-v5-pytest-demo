"""Reads uploaded files. The filename is validated to prevent path traversal
(CWE-22): any filename that would escape the uploads/ directory is rejected."""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    target_path = os.path.realpath(os.path.join("uploads", filename))
    if not target_path.startswith(uploads_dir + os.sep) and target_path != uploads_dir:
        raise ValueError(
            f"Invalid filename {filename!r}: path traversal detected."
        )
    with open(target_path) as handle:
        return handle.read()
