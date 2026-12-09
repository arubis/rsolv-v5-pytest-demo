"""Reads uploaded files. Deliberately vulnerable: the name is concatenated
into the path, so "../" escapes the uploads directory (CWE-22)."""

import os


def read_upload(filename):
    base = os.path.realpath("uploads")
    target = os.path.realpath(os.path.join("uploads", filename))
    if not target.startswith(base + os.sep) and target != base:
        raise ValueError(f"Access denied: '{filename}' escapes the uploads directory")
    with open(target) as handle:
        return handle.read()
