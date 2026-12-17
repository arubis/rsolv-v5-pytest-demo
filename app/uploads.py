"""Reads uploaded files. Deliberately vulnerable: the name is concatenated
into the path, so "../" escapes the uploads directory (CWE-22)."""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    requested_path = os.path.realpath(os.path.join("uploads", filename))
    if not requested_path.startswith(uploads_dir + os.sep) and requested_path != uploads_dir:
        raise ValueError(f"Access denied: path traversal detected for {filename!r}")
    with open(requested_path) as handle:
        return handle.read()
