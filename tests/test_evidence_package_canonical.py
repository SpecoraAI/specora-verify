"""Section 3 of the evidence package format: canonical JSON, rule by rule."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from specora_verify.canonical import canonical_json_bytes
from specora_verify.evidence_package.canonical import (
    MAX_SAFE_INTEGER,
    CanonicalError,
    canonical_bytes,
    parse_canonical,
    same_value,
)


def test_section_3_example() -> None:
    # The spec's example; rule 6 escapes the e-acute, which gives the 32 bytes it states.
    out = canonical_bytes({"b": 1, "a": ["é", None, True]})
    assert out == b'{"a":["\\u00e9",null,true],"b":1}'
    assert len(out) == 32


@pytest.mark.parametrize(
    ("text", "encoded"),
    [
        ('"', '\\"'),
        ("\\", "\\\\"),
        ("\b\t\n\f\r", "\\b\\t\\n\\f\\r"),
        ("\x00\x1f", "\\u0000\\u001f"),
        ("\x7f", "\\u007f"),
        ("/", "/"),
        (" ~", " ~"),
        ("é€", "\\u00e9\\u20ac"),
        ("\U0001f600", "\\ud83d\\ude00"),
        ("﻿", "\\ufeff"),
    ],
)
def test_string_escapes(text: str, encoded: str) -> None:
    assert canonical_bytes(text) == f'"{encoded}"'.encode()
    assert parse_canonical(canonical_bytes(text)) == text


def test_keys_sorted_by_code_point() -> None:
    value = {"b": 0, "a": 0, "B": 0, "é": 0, "aa": 0, "": 0}
    assert canonical_bytes(value) == b'{"":0,"B":0,"a":0,"aa":0,"b":0,"\\u00e9":0}'


def test_integer_range() -> None:
    assert canonical_bytes(MAX_SAFE_INTEGER) == str(MAX_SAFE_INTEGER).encode()
    assert canonical_bytes(-MAX_SAFE_INTEGER) == str(-MAX_SAFE_INTEGER).encode()
    for bad in (MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1):
        with pytest.raises(CanonicalError):
            canonical_bytes(bad)


@pytest.mark.parametrize("value", [1.0, float("nan"), b"x", (1,), {1: "x"}, object()])
def test_values_outside_the_domain_are_refused(value: object) -> None:
    with pytest.raises(CanonicalError):
        canonical_bytes(value)


@pytest.mark.parametrize(
    "data",
    [
        b'{"a":1,"a":1}',  # duplicate key
        b'{"a":1.0}',  # fraction
        b'{"a":1e2}',  # exponent
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":-0}',  # not the canonical zero
        b'{"a":01}',  # leading zero (not even JSON)
        b'{"b":1,"a":1}',  # unsorted
        b'{"a": 1}',  # whitespace
        b'{"a":1}\n',  # trailing newline
        b'\xef\xbb\xbf{"a":1}',  # byte order mark
        b'{"a":"\\u00E9"}',  # upper case hex
        b'{"a":"\\/"}',  # escaped slash
        b'{"a":"\\ud800"}',  # lone surrogate
        b'{"a":"\xc3\xa9"}',  # raw UTF-8, not escaped
        b'{"a":9007199254740992}',  # 2^53
        b"[" * 100 + b"]" * 100,  # too deep
        b"",
        b"nul",
    ],
)
def test_non_canonical_documents_are_refused(data: bytes) -> None:
    with pytest.raises(CanonicalError):
        parse_canonical(data)


def test_same_value_respects_json_types() -> None:
    assert same_value(1, 1)
    assert not same_value(True, 1)
    assert not same_value(0, False)
    assert not same_value("1", 1)
    assert same_value({"a": [1, None]}, {"a": [1, None]})


_TEXT = st.text(alphabet=st.characters(exclude_categories=("Cs",)))
_VALUES = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-MAX_SAFE_INTEGER, max_value=MAX_SAFE_INTEGER)
    | _TEXT,
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(_TEXT, inner, max_size=4),
    max_leaves=20,
)


@given(_VALUES)
def test_round_trip_and_agreement_with_the_wire_spec_canonicalizer(value) -> None:
    data = canonical_bytes(value)
    assert same_value(parse_canonical(data), value)
    assert data == canonical_json_bytes(value)
