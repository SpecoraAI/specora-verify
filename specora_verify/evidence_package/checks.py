"""Small checks shared by every step: types, identifiers, timestamps, canonical JSON.

Each one either returns a value or raises ``PackageCheckError`` for the
step that called it.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any

from .canonical import CanonicalError, parse_canonical
from .errors import PackageCheckError
from .text import quoted

_IDENTIFIER = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HASH = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{6})Z"
)
_SECONDS_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z"
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_count(value: Any) -> bool:
    return type(value) is int and value >= 0


def _is_nonempty_str(value: Any) -> bool:
    return type(value) is str and value != ""


def _is_identifier(value: Any) -> bool:
    return type(value) is str and _IDENTIFIER.fullmatch(value) is not None


def _is_hash(value: Any) -> bool:
    return type(value) is str and _HASH.fullmatch(value) is not None


def _real_instant(match: re.Match[str] | None) -> bool:
    if match is None:
        return False
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    try:
        datetime(year, month, day, hour, minute, second)
    except ValueError:
        return False
    return True


def _is_timestamp(value: Any) -> bool:
    return type(value) is str and _real_instant(_TIMESTAMP.fullmatch(value))


def _is_seconds_timestamp(value: Any) -> bool:
    return type(value) is str and _real_instant(_SECONDS_TIMESTAMP.fullmatch(value))


def _canonical(step: int, what: str, data: bytes) -> Any:
    try:
        return parse_canonical(data)
    except CanonicalError as exc:
        raise PackageCheckError(
            step, "non_canonical_json", f"{what} is not canonical JSON: {exc}."
        ) from None


def _object(step: int, what: str, value: Any, keys: frozenset[str]) -> dict[str, Any]:
    """``value`` is an object with exactly ``keys``."""
    if type(value) is not dict:
        raise PackageCheckError(step, "wrong_type", f"{what} is not a JSON object.")
    if set(value) != keys:
        extra = sorted(set(value) - keys)
        missing = sorted(keys - set(value))
        parts = []
        if missing:
            parts.append("missing " + ", ".join(missing))
        if extra:
            parts.append("unexpected " + ", ".join(quoted(k, 60) for k in extra))
        raise PackageCheckError(
            step, "wrong_keys", f"{what} has the wrong keys ({'; '.join(parts)})."
        )
    return value


def _require(step: int, ok: bool, code: str, message: str) -> None:
    if not ok:
        raise PackageCheckError(step, code, message)
