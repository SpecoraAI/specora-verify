"""Counting the upstream records a reader does not map.

A provider's export can hold records that have no place in a canonical
evidence bundle: every bundle record states a model, a decision and a context
hash (``docs/schemas/canonical-bundle-v1.0.json``), and a provider's own log
often lacks one. A reader counts such a record here, under a reason, and names
the fields the record does not hold. It makes up no decision. What a bundle record
states when another value is absent is in the table of each guide in ``docs/readers/``.

``record_count`` plus the sum of the ``not_mapped`` counts equals the number of
records in the input.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from specora_verify.errors import ReaderIOError, ReaderSchemaError
from specora_verify.jsonload import loads_strict

# The record has the form the provider documents and lacks a field that every
# bundle record must have. The fields are named in ``NotMapped.missing``.
REASON_FIELDS_NOT_IN_RECORD = "fields_not_in_record"
# The record states a decision about something other than a model request, for
# example an administrator's answer to a request for a connector.
REASON_OTHER_SUBJECT = "other_subject"
# The record reports on a request that has a record of its own.
REASON_FOLLOW_UP_EVENT = "follow_up_event"
# The record comes from a service this reader does not cover.
REASON_OTHER_SOURCE = "other_source"
# The ledger entry has no receipt, or its receipt is not issued yet.
REASON_NO_RECEIPT = "no_receipt"
# The record's id was read before in the same input.
REASON_DUPLICATE = "duplicate"
# The record could not be read. Only with ``strict=False``; a strict read stops.
REASON_MALFORMED = "malformed"

_MAX_KINDS_IN_TEXT = 8


@dataclass(frozen=True)
class NotMapped:
    """One group of records that were read and not mapped.

    Attributes:
        reason: One of the ``REASON_*`` values in this module.
        count: Number of records in the group.
        missing: What the records do not hold, for example
            ``("model", "decision")``. These are names of bundle fields, and for
            ``azure-cl`` the names of the fields the reader looks for in the
            entry. Empty when the reason is another one.
        kinds: The export's own name for what was recorded (an event name, an
            activity type, for ``azure-cl`` the collection id, for
            ``other_source`` the name of the service) and how often it occurs,
            sorted by name.
    """

    reason: str
    count: int
    missing: tuple[str, ...] = ()
    kinds: tuple[tuple[str, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """JSON form used in the CLI summary and in ``metadata.json``."""
        return {
            "reason": self.reason,
            "count": self.count,
            "missing": list(self.missing),
            "kinds": dict(self.kinds),
        }

    def text(self) -> str:
        """One line for a terminal. Upstream names are quoted and escaped."""
        line = f"{self.count} record(s) not mapped: {self.reason}"
        if self.missing:
            line += f"; not in the record: {', '.join(self.missing)}"
        if self.kinds:
            shown = ", ".join(f"{name!a} ({n})" for name, n in self.kinds[:_MAX_KINDS_IN_TEXT])
            more = len(self.kinds) - _MAX_KINDS_IN_TEXT
            line += f"; kinds: {shown}" + (f" and {more} more" if more > 0 else "")
        return line


@dataclass
class RecordOutcome:
    """What became of one upstream record.

    ``mapped`` is the bundle record. When it is ``None`` the record is counted
    under ``reason``, and ``warning`` says what was wrong with this one record
    if there is something to say about it alone.
    """

    mapped: dict[str, Any] | None
    warning: str | None = None
    reason: str = REASON_MALFORMED
    kind: str | None = None
    missing: tuple[str, ...] = ()


@dataclass
class NotMappedCounter:
    """Collects records that were not mapped while a reader runs."""

    _groups: dict[tuple[str, tuple[str, ...]], dict[str, int]] = field(default_factory=dict)

    def add(self, reason: str, *, kind: Any = None, missing: tuple[str, ...] = ()) -> None:
        name = kind if isinstance(kind, str) else ""
        kinds = self._groups.setdefault((reason, missing), {})
        kinds[name] = kinds.get(name, 0) + 1

    def add_outcome(self, outcome: RecordOutcome) -> None:
        """Count ``outcome`` if its record was not mapped."""
        if outcome.mapped is None:
            self.add(outcome.reason, kind=outcome.kind, missing=outcome.missing)

    def warnings(self) -> list[str]:
        """One line per group whose records have no warning of their own."""
        return [
            group.text()
            for group in self.result()
            if group.reason not in (REASON_MALFORMED, REASON_DUPLICATE)
        ]

    def result(self) -> tuple[NotMapped, ...]:
        """The groups in a fixed order, so that two reads give the same result."""
        return tuple(
            NotMapped(
                reason=reason,
                count=sum(kinds.values()),
                missing=missing,
                kinds=tuple(sorted((k, n) for k, n in kinds.items() if k)),
            )
            for (reason, missing), kinds in sorted(self._groups.items())
        )


def total(groups: tuple[NotMapped, ...]) -> int:
    """Number of records in all groups."""
    return sum(group.count for group in groups)


def empty_result_message(provider: str, groups: tuple[NotMapped, ...]) -> str:
    """Why a read gave no bundle record: an empty input, or nothing to map."""
    count = total(groups)
    if count == 0:
        return f"'{provider}' export contains zero records"
    return (
        f"'{provider}' export holds {count} record(s) and none can be mapped to a bundle record ("
        + "; ".join(group.text() for group in groups)
        + ")"
    )


def read_input(path: Path) -> str:
    """The text of an export. A file that is missing or not UTF-8 is an I/O error."""
    if not path.exists():
        raise ReaderIOError(str(path), "file not found")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReaderIOError(str(path), f"read failed: {exc}") from exc


def json_lines(raw: str) -> Iterator[tuple[int, Any]]:
    """The value of each line of a JSON Lines text, with the number of the line.

    Blank lines are left out. In place of a value there is a ``JSONDecodeError``
    when the text is not JSON; the caller decides what to do with it.

    A line feed ends a line. JSON allows characters such as U+2028 inside a string,
    so a line is cut at the other separators that ``str.splitlines`` knows only when
    it is not JSON as a whole and one of its parts is, as in a JSON text sequence
    (RFC 7464), where a record separator stands before each value.
    """
    for lineno, line in enumerate(raw.split("\n"), start=1):
        if not line.strip():
            continue
        whole = _value_or_error(line)
        if isinstance(whole, json.JSONDecodeError):
            parts = [_value_or_error(part) for part in line.splitlines() if part.strip()]
            if not all(isinstance(part, json.JSONDecodeError) for part in parts):
                yield from ((lineno, part) for part in parts)
                continue
        yield lineno, whole


def _value_or_error(text: str) -> Any:
    try:
        return loads_strict(text)
    except json.JSONDecodeError as exc:
        return exc


def stand_in_warning(where: str, *fields: tuple[str, Any, Any]) -> str | None:
    """A warning when a mapped record does not state a value, and what the bundle has instead.

    Each field is its name, the value the record states and the value of the bundle
    record. A value that is ``None`` or empty is not stated.
    """
    absent = [(name, used) for name, stated, used in fields if stated is None or stated == ""]
    if not absent:
        return None
    return (
        f"{where}: not in the record: {', '.join(name for name, _ in absent)}; the bundle "
        f"record states {', '.join(f'{used!r}' for _, used in absent)} in its place"
    )


@contextmanager
def value_errors_named(provider: str) -> Iterator[None]:
    """Turn a value of an unexpected type or size into a schema error.

    The mapping code looks values up in sets, calls string methods on them and
    converts times. With valid JSON of another shape that raises a built-in
    exception. Here it becomes the error of this one record, so that a read that
    is not strict goes on with the next one.
    """
    try:
        yield
    except (TypeError, ValueError, AttributeError, OverflowError, OSError) as exc:
        raise ReaderSchemaError(
            provider, f"a field has a value of an unexpected type or size ({exc})"
        ) from exc


def is_iso_time(value: Any, *, zone_required: bool = True) -> bool:
    """True for an ISO 8601 date and time, with or without a fraction."""
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None or not zone_required
