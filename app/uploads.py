"""Reads uploaded files. Deliberately vulnerable: the name is concatenated
into the path, so "../" escapes the uploads directory (CWE-22)."""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    target_path = os.path.realpath(os.path.join("uploads", filename))
    if not target_path.startswith(uploads_dir + os.sep) and target_path != uploads_dir:
        raise ValueError(f"Access denied: path escapes the uploads directory")
    with open(target_path) as handle:
        return handle.read()
