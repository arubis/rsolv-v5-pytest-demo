"""Reads uploaded files. The filename is validated to prevent directory
traversal (CWE-22): the resolved path must remain inside uploads/.
"""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    requested_path = os.path.realpath(os.path.join("uploads", filename))
    if not requested_path.startswith(uploads_dir + os.sep) and requested_path != uploads_dir:
        raise ValueError("Access denied: path is outside the uploads directory.")
    with open(requested_path) as handle:
        return handle.read()
