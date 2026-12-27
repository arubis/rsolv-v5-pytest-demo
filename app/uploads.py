"""Reads uploaded files. Deliberately vulnerable: the name was concatenated
into the path, so "../" could escape the uploads directory (CWE-22).
"""
import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    target_path = os.path.realpath(os.path.join("uploads", filename))
    if not target_path.startswith(uploads_dir + os.sep) and target_path != uploads_dir:
        raise ValueError(f"Access denied: path traversal detected in filename: {filename!r}")
    with open(target_path) as handle:
        return handle.read()
