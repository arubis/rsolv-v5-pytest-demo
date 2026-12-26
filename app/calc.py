"""A tiny calculator. Only digits, +, -, parentheses and spaces reach eval,
with no builtins, so nothing but integer arithmetic can run."""

import re

_SAFE = re.compile(r"[0-9+\- ()]{1,32}")


def calculate(expression):
    if not isinstance(expression, str) or not _SAFE.fullmatch(expression):
        raise ValueError("unsupported expression")
    result = eval(expression, {"__builtins__": {}}, {})
    return result
