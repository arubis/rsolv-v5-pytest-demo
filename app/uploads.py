"""Reads uploaded files. The filename is validated to prevent directory
traversal attacks (CWE-22): any path that escapes the uploads/ directory
is rejected with a ValueError.
"""

import os


def read_upload(filename):
    uploads_dir = os.path.realpath("uploads")
    target_path = os.path.realpath(os.path.join("uploads", filename))
    if not target_path.startswith(uploads_dir + os.sep) and target_path != uploads_dir:
        raise ValueError(
            f"Invalid filename: '{filename}' would escape the uploads directory."
        )
    with open(target_path) as handle:
        return handle.read()
