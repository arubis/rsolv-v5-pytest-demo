"""Reads uploaded files. The filename is validated to prevent directory
traversal attacks (CWE-22): the resolved path must stay within uploads/."""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    requested_path = os.path.realpath(os.path.join("uploads", filename))
    if not requested_path.startswith(uploads_dir + os.sep) and requested_path != uploads_dir:
        raise ValueError(f"Invalid filename: path traversal detected in {filename!r}")
    with open(requested_path) as handle:
        return handle.read()
