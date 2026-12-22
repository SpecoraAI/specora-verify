"""Canonical JSON, as defined in section 3 of the evidence package format v1.

The serializer below follows the numbered rules of section 3 of
``docs/evidence-package-v1.md`` one by one and does not use ``json.dumps``, so
that a reader can compare the code with the document line by line. The tests
check that it gives the same bytes as ``specora_verify.canonical`` for every
value a package can hold.

Parsing uses the shared strict loader, which refuses duplicate object keys,
NaN and Infinity. The serializer then refuses floats, integers outside
+/-(2**53 - 1), lone UTF-16 surrogates and nesting deeper than ``MAX_DEPTH``.
A document counts as canonical only when
serializing the parsed value again gives back exactly the original bytes.
"""

from __future__ import annotations

from typing import Any

from specora_verify.jsonload import DuplicateKeyError, loads_strict

MAX_SAFE_INTEGER = 2**53 - 1
# Package documents nest a handful of levels deep. Anything far deeper is
# refused rather than walked.
MAX_DEPTH = 64

_SHORT_ESCAPES = {
    0x22: '\\"',
    0x5C: "\\\\",
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
}


class CanonicalError(ValueError):
    """A value or a byte string is outside canonical JSON."""


def _encode_string(text: str, out: list[str]) -> None:
    out.append('"')
    for char in text:
        cp = ord(char)
        if cp in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[cp])
        elif 0x20 <= cp <= 0x7E:
            out.append(char)
        elif cp < 0x20 or cp == 0x7F:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            raise CanonicalError("string holds a lone UTF-16 surrogate")
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            v = cp - 0x10000
            out.append(f"\\u{0xD800 + (v >> 10):04x}\\u{0xDC00 + (v & 0x3FF):04x}")
    out.append('"')


def _encode(value: Any, out: list[str], depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CanonicalError(f"nesting deeper than {MAX_DEPTH} levels")
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif type(value) is int:
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalError("integer outside -(2^53 - 1) to 2^53 - 1")
        out.append(str(value))
    elif type(value) is str:
        _encode_string(value, out)
    elif type(value) is list:
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out, depth + 1)
        out.append("]")
    elif type(value) is dict:
        for key in value:
            if type(key) is not str:
                raise CanonicalError("object key is not a string")
        out.append("{")
        # Python compares str by code point, which is the order rule 1 asks for.
        for i, key in enumerate(sorted(value)):
            if i:
                out.append(",")
            _encode_string(key, out)
            out.append(":")
            _encode(value[key], out, depth + 1)
        out.append("}")
    else:
        raise CanonicalError(f"value of type {type(value).__name__} is outside the format")


def canonical_bytes(value: Any) -> bytes:
    """C(value): the canonical JSON bytes of ``value``."""
    out: list[str] = []
    _encode(value, out, 0)
    return "".join(out).encode("ascii")


def parse_canonical(data: bytes) -> Any:
    """Parse ``data`` and confirm it is canonical JSON. Raises CanonicalError."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise CanonicalError("contains bytes outside ASCII") from None
    try:
        value = loads_strict(text)
    except DuplicateKeyError:
        # The key is package text, so the message does not repeat it.
        raise CanonicalError("object has a duplicate key") from None
    except ValueError as exc:
        raise CanonicalError(f"not valid JSON ({exc})") from None
    if canonical_bytes(value) != data:
        raise CanonicalError("valid JSON but not in canonical form")
    return value


def same_value(a: Any, b: Any) -> bool:
    """Equality that respects JSON types (``true`` is not ``1``)."""
    try:
        return canonical_bytes(a) == canonical_bytes(b)
    except CanonicalError:
        return False
