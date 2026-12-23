"""Reads uploaded files. The file name is validated against the uploads
directory to prevent path traversal (CWE-22)."""

import os

UPLOADS_DIR = os.path.realpath("uploads")


def read_upload(filename):
    target = os.path.realpath(os.path.join("uploads", filename))
    if not target.startswith(UPLOADS_DIR + os.sep) and target != UPLOADS_DIR:
        raise ValueError(f"Access denied: path escapes the uploads directory")
    with open(target) as handle:
        return handle.read()
