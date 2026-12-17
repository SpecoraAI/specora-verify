"""Strict JSON loading.

The standard ``json`` module keeps the last value when an object repeats a
key. Two readers of the same bytes can then see different content: one tool
shows the first value, this tool hashes the last. Every JSON input this tool
reads is loaded here instead, and a repeated key is an error. So are NaN,
Infinity and -Infinity, which Python accepts but JSON does not, a number too
large to hold (such as ``1e999999``, which Python would read as infinity),
and nesting deeper than ``MAX_NESTING`` arrays and objects, which no input of
this tool needs and which later processing could not handle.

``DuplicateKeyError`` is a ``json.JSONDecodeError``, so code that already
treats unparseable JSON as a failure treats a repeated key the same way.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

MAX_NESTING = 100


class DuplicateKeyError(json.JSONDecodeError):
    """Raised when a JSON object repeats a key."""

    def __init__(self, key: str) -> None:
        message = f"JSON object repeats the key '{key}'"
        ValueError.__init__(self, message)
        self.msg = message
        self.doc = ""
        self.pos = 0
        self.lineno = 0
        self.colno = 0
        self.key = key

    def __str__(self) -> str:
        return self.msg

    def __reduce__(self) -> tuple[Any, ...]:
        return (DuplicateKeyError, (self.key,))


class NonStandardNumberError(json.JSONDecodeError):
    """Raised for NaN, Infinity or -Infinity, which JSON does not allow."""

    def __init__(self, token: str) -> None:
        message = f"'{token}' is not a JSON number (NaN and Infinity are not valid JSON)"
        ValueError.__init__(self, message)
        self.msg = message
        self.doc = ""
        self.pos = 0
        self.lineno = 0
        self.colno = 0
        self.token = token

    def __str__(self) -> str:
        return self.msg

    def __reduce__(self) -> tuple[Any, ...]:
        return (NonStandardNumberError, (self.token,))


class InputShapeError(json.JSONDecodeError):
    """Raised for JSON that is valid but out of range or nested too deeply."""

    def __init__(self, message: str) -> None:
        ValueError.__init__(self, message)
        self.msg = message
        self.doc = ""
        self.pos = 0
        self.lineno = 0
        self.colno = 0

    def __str__(self) -> str:
        return self.msg

    def __reduce__(self) -> tuple[Any, ...]:
        return (InputShapeError, (self.msg,))


def _reject_constant(token: str) -> Any:
    raise NonStandardNumberError(token)


def _finite_float(token: str) -> float:
    value = float(token)
    if math.isinf(value):
        raise InputShapeError(f"the number {token[:40]} is too large to hold")
    return value


def _bounded_int(token: str) -> int:
    try:
        return int(token)
    except ValueError:  # longer than the interpreter's limit on integer digits
        raise InputShapeError(f"an integer with {len(token)} digits is too long") from None


def _check_nesting(data: Any) -> None:
    """Refuse arrays and objects nested deeper than MAX_NESTING (checked without recursion)."""
    stack = [(data, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            children: Any = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth > MAX_NESTING:
            raise InputShapeError(f"arrays and objects are nested more than {MAX_NESTING} deep")
        stack.extend((child, depth + 1) for child in children)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError(key)
        obj[key] = value
    return obj


def loads_strict(text: str | bytes | bytearray) -> Any:
    """Parse JSON, rejecting any object that repeats a key and NaN or Infinity.

    Raises:
        DuplicateKeyError: an object repeats a key
        NonStandardNumberError: the text uses NaN, Infinity or -Infinity
        InputShapeError: a number is too large, or nesting exceeds MAX_NESTING
        json.JSONDecodeError: the text is not JSON
    """
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
            parse_int=_bounded_int,
        )
    except RecursionError:
        raise InputShapeError("arrays and objects are nested too deeply") from None
    _check_nesting(data)
    return data


def load_path_strict(path: str | Path) -> Any:
    """Read a UTF-8 file and parse it with :func:`loads_strict`."""
    return loads_strict(Path(path).read_text(encoding="utf-8"))
