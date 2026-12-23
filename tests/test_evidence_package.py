"""Evidence package checks: the vectors, and packages changed in one place.

Three kinds of package:

- the vectors under ``specora_verify/vectors/evidence-package/``;
- a vector changed without signing it again, which must stop at the
  signature, the manifest hash or a file hash;
- a vector changed and then signed with a fresh key (``Rebuilder``). Its
  signature is valid, so it reaches the record, count and numbering checks,
  which is what a dishonest signer, or a signer with a bug, would run into.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from specora_verify.errors import VerificationError
from specora_verify.evidence_package import verify_evidence_package
from specora_verify.evidence_package.canonical import canonical_bytes
from specora_verify.evidence_package.verify import LIMITATION_CODES_V1, VerifiedPackage
from tests.evidence_package_build import (
    ALL_FILES,
    EXPECTED,
    GAPS,
    LIMITATIONS,
    MANIFEST,
    PROXY,
    SELF,
    SIGNATURE,
    TEST_FINGERPRINT,
    TEST_KEY_ID,
    TEST_KEY_PATH,
    VECTORS,
    WRONG_KEY_ID,
    WRONG_KEY_PATH,
    ZERO,
    Rebuilder,
    assert_fails,
    check,
    jsonl,
    lines_of,
    make_zip,
    public_key,
    read_zip,
)

deep = copy.deepcopy


@pytest.fixture(scope="module")
def test_key():
    return public_key(TEST_KEY_PATH)


@pytest.fixture(scope="module")
def wrong_key():
    return public_key(WRONG_KEY_PATH)


@pytest.fixture(scope="module")
def rebuilder() -> Rebuilder:
    return Rebuilder()


@pytest.fixture
def gap_files() -> dict[str, bytes]:
    return read_zip(GAPS)


@pytest.fixture
def gap_records(gap_files) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return lines_of(gap_files[PROXY]), lines_of(gap_files[SELF])


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------


def test_every_vector_is_covered() -> None:
    assert {p.stem for p in (VECTORS / "valid").glob("*.zip")} == set(EXPECTED["valid"])
    assert {p.stem for p in (VECTORS / "tampered").glob("*.zip")} == set(EXPECTED["tampered"])
    assert len(EXPECTED["valid"]) == 4
    assert len(EXPECTED["tampered"]) >= 8


def test_vectors_are_what_the_build_script_writes() -> None:
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, str(root / "tools" / "build_evidence_package_vectors.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ),
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("name", sorted(EXPECTED["valid"]))
def test_valid_vector_passes_with_expected_counts(name: str) -> None:
    result = verify_evidence_package(
        VECTORS / "valid" / f"{name}.zip", public_key=TEST_KEY_PATH.read_bytes(), key_id=TEST_KEY_ID
    )
    assert (result.valid, result.verdict, result.failure) == (True, "VERIFIED", None)
    assert result.package is not None
    want = EXPECTED["valid"][name]
    manifest = result.package.manifest
    assert manifest["counts"]["proxy_attempts"] == want["proxy_attempts"]
    assert manifest["counts"]["self_reported"] == want["self_reported"]
    assert len(result.package.self_records) == want["self_reported"]
    assert manifest["population"]["statement"] == want["population_statement"]
    assert result.package.signature["supersedes_package_id"] == want["supersedes_package_id"]
    assert len(result.package.gaps) == want["proxy_attempts"]["gaps"]


@pytest.mark.parametrize("name", sorted(EXPECTED["tampered"]))
def test_tampered_vector_fails(name: str) -> None:
    data = (VECTORS / "tampered" / f"{name}.zip").read_bytes()
    result = verify_evidence_package(
        data, public_key=TEST_KEY_PATH.read_bytes(), key_id=TEST_KEY_ID
    )
    assert (result.valid, result.verdict, result.package) == (False, "FAILED", None)
    want = EXPECTED["tampered"][name]
    assert_fails(result.failure, want["step"], want["code"])


def test_wrong_key_with_its_own_id_fails(wrong_key) -> None:
    assert_fails(check(GAPS.read_bytes(), wrong_key, WRONG_KEY_ID), 3, "key_id_mismatch")


def test_wrong_key_under_the_package_key_id_fails(wrong_key) -> None:
    assert_fails(check(GAPS.read_bytes(), wrong_key, TEST_KEY_ID), 4, "signature_invalid")


@pytest.mark.parametrize("key_id", ["other-id", "", TEST_KEY_ID.upper(), TEST_KEY_ID + " "])
def test_test_key_under_any_other_id_fails(key_id: str, test_key) -> None:
    assert_fails(check(GAPS.read_bytes(), test_key, key_id), 3, "key_id_mismatch")


def test_deflated_and_reordered_copy_passes(gap_files, test_key) -> None:
    """Section 2: the container is not covered, so zipping again must not matter."""
    data = make_zip(sorted(gap_files.items(), reverse=True), compression=zipfile.ZIP_DEFLATED)
    assert isinstance(check(data, test_key, TEST_KEY_ID), VerifiedPackage)


def test_vector_key_fingerprint_is_the_one_listed() -> None:
    from specora_verify.key_source import KeySource

    source = KeySource.from_key_data(TEST_KEY_PATH.read_bytes(), supplied_via="test")
    assert source.fingerprint == TEST_FINGERPRINT


@pytest.mark.parametrize("schema", ["v2", "v10", "v1.1"])
def test_any_other_format_version_fails_and_says_so(schema: str, gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["schema"] = f"specora.evidence-package/{schema}"

    files = rebuilder.build(gap_files, manifest_edit=edit)
    for extra in ({}, {"records/later.jsonl": b""}):
        result = check({**files, **extra}, rebuilder.public, rebuilder.key_id)
        assert_fails(result, 1, "unsupported_version")
        assert f"specora.evidence-package/{schema}" in result.message
        assert "does not mean the package was changed" in result.message


# Library entry point ----------------------------------------------------------


def test_key_forms_accepted_by_the_library(rebuilder, gap_files) -> None:
    data = make_zip(rebuilder.build(gap_files))
    for key in (rebuilder.raw, rebuilder.raw.hex(), base64.b64encode(rebuilder.raw).decode()):
        assert verify_evidence_package(data, public_key=key, key_id=rebuilder.key_id).valid


@pytest.mark.parametrize("key", ["", "not a key", b"\x00" * 31, "01" + "00" * 31])
def test_unusable_key_raises(key) -> None:
    # The last one is a small-order point, under which signatures prove nothing.
    with pytest.raises(VerificationError):
        verify_evidence_package(GAPS, public_key=key, key_id=TEST_KEY_ID)


def test_empty_key_id_raises() -> None:
    with pytest.raises(VerificationError):
        verify_evidence_package(GAPS, public_key=TEST_KEY_PATH.read_bytes(), key_id="")


# ---------------------------------------------------------------------------
# No re-signing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ALL_FILES)
@pytest.mark.parametrize("where", [0.1, 0.5, 0.9])
def test_flipped_byte_in_any_file_fails(name: str, where: float, gap_files, test_key) -> None:
    data = bytearray(gap_files[name])
    i = int(len(data) * where)
    data[i] ^= 0x01
    tampered = {**gap_files, name: bytes(data)}
    result = check(tampered, test_key, TEST_KEY_ID)
    assert not isinstance(result, VerifiedPackage)
    # Which step catches it depends on the file: the signature covers
    # signature.json and the manifest; the manifest covers the rest.
    expected_steps = {SIGNATURE: {2, 3, 4}, MANIFEST: {5}, PROXY: {7}, SELF: {7}, LIMITATIONS: {7}}
    assert result.step in expected_steps[name], str(result)


def test_flipped_byte_in_the_archive_itself_fails(test_key) -> None:
    data = bytearray(GAPS.read_bytes())
    # Inside the stored bytes of the first entry: the CRC no longer matches.
    data[200] ^= 0x01
    assert_fails(check(bytes(data), test_key, TEST_KEY_ID), 1, "archive_refused")


def test_reordered_keys_in_manifest_fail_without_resigning(gap_files, test_key) -> None:
    manifest = json.loads(gap_files[MANIFEST])
    reordered = json.dumps(dict(reversed(list(manifest.items()))), separators=(",", ":")).encode()
    assert_fails(
        check({**gap_files, MANIFEST: reordered}, test_key, TEST_KEY_ID),
        5,
        "manifest_hash_mismatch",
    )


def test_reordered_keys_in_signature_json_fail(gap_files, test_key) -> None:
    sig = json.loads(gap_files[SIGNATURE])
    reordered = json.dumps(dict(reversed(list(sig.items()))), separators=(",", ":")).encode()
    assert_fails(
        check({**gap_files, SIGNATURE: reordered}, test_key, TEST_KEY_ID), 2, "non_canonical_json"
    )


@pytest.mark.parametrize(
    ("extra", "code"),
    [
        ("notes.txt", "unknown_entry"),
        ("records/other.jsonl", "unknown_entry"),
        ("records/", "archive_refused"),
        ("../manifest.json", "archive_refused"),
        ("/manifest.json", "archive_refused"),
        ("Manifest.json", "archive_refused"),
    ],
)
def test_extra_entry_fails(extra: str, code: str, gap_files, test_key) -> None:
    entries = [*gap_files.items(), (extra, b"x")]
    assert_fails(check(make_zip(entries), test_key, TEST_KEY_ID), 1, code)


def test_directory_entry_fails(gap_files, test_key) -> None:
    buf = io.BytesIO(make_zip(gap_files))
    with zipfile.ZipFile(buf, "a") as zf:
        info = zipfile.ZipInfo("records/", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (0o040755 << 16) | 0x10
        zf.writestr(info, b"")
    assert_fails(check(buf.getvalue(), test_key, TEST_KEY_ID), 1, "unknown_entry")


@pytest.mark.parametrize("name", ALL_FILES)
def test_missing_entry_fails(name: str, gap_files, test_key) -> None:
    files = {k: v for k, v in gap_files.items() if k != name}
    assert_fails(check(files, test_key, TEST_KEY_ID), 1, "missing_entry")


def test_duplicate_entry_fails_even_with_identical_bytes(gap_files, test_key) -> None:
    entries = [*gap_files.items(), (MANIFEST, gap_files[MANIFEST])]
    with pytest.warns(UserWarning):  # zipfile warns when writing a duplicate name
        data = make_zip(entries)
    assert_fails(check(data, test_key, TEST_KEY_ID), 1, "duplicate_entry")


def test_backslash_name_is_not_a_package_name(gap_files, test_key) -> None:
    files = dict(gap_files)
    files["records\\proxy_attempts.jsonl"] = files.pop(PROXY)
    data = make_zip(files)
    assert b"records\\proxy_attempts.jsonl" in data  # on every platform
    assert_fails(check(data, test_key, TEST_KEY_ID), 1, "archive_refused")


def test_wrong_key_id_fails(gap_files, test_key) -> None:
    assert_fails(check(gap_files, test_key, TEST_KEY_ID + "-2"), 3, "key_id_mismatch")


def test_wrong_key_fails(gap_files, rebuilder) -> None:
    # A real, valid Ed25519 key that did not sign the package, under the package's key id.
    assert_fails(check(gap_files, rebuilder.public, TEST_KEY_ID), 4, "signature_invalid")


@pytest.mark.parametrize(
    ("cut", "code"),
    [
        (lambda s: s[:-4], "bad_signature_length"),  # still valid base64, 61 bytes
        (lambda s: s[:-1], "bad_signature_encoding"),  # padding broken
        (lambda s: s[:-2], "bad_signature_encoding"),
        (lambda s: "", "bad_signature_length"),
        (lambda s: s[:43] + "=", "bad_signature_encoding"),
    ],
)
def test_truncated_signature_fails(cut, code: str, gap_files, test_key) -> None:
    sig = json.loads(gap_files[SIGNATURE])
    sig["signature"] = cut(sig["signature"])
    result = check({**gap_files, SIGNATURE: canonical_bytes(sig)}, test_key, TEST_KEY_ID)
    assert_fails(result, 4, code)


def test_signature_with_non_zero_padding_bits_fails(gap_files, test_key) -> None:
    sig = json.loads(gap_files[SIGNATURE])
    s = sig["signature"]
    # The last data character before "==" carries 4 unused bits; set one.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = s[-3]
    sig["signature"] = s[:-3] + alphabet[alphabet.index(last) | 1] + "=="
    if sig["signature"] == s:
        sig["signature"] = s[:-3] + alphabet[alphabet.index(last) | 2] + "=="
    assert_fails(
        check({**gap_files, SIGNATURE: canonical_bytes(sig)}, test_key, TEST_KEY_ID),
        4,
        "bad_signature_encoding",
    )


def test_compressed_bomb_is_cut_off(gap_files, test_key) -> None:
    # 20 MB of zeros deflates to about 20 KB. The bound applies to the
    # declared size after decompression, not to the compressed one.
    files = {**gap_files, LIMITATIONS: b"\x00" * (20 << 20)}
    data = make_zip(files, compression=zipfile.ZIP_DEFLATED)
    assert len(data) < 200_000
    result = check(data, test_key, TEST_KEY_ID, 1 << 20)
    assert_fails(result, 1, "archive_refused")
    assert "--max-uncompressed-bytes" in result.message


def test_archive_size_bound(gap_files, test_key) -> None:
    assert_fails(check(gap_files, test_key, TEST_KEY_ID, 1000), 1, "archive_too_large")


@pytest.mark.parametrize("data", [b"", b"not a zip", b"PK\x03\x04" + b"\x00" * 100, b"\x00" * 30])
def test_not_a_zip_fails(data: bytes, test_key) -> None:
    assert_fails(check(data, test_key, TEST_KEY_ID), 1, "archive_refused")


def test_unsupported_compression_fails(gap_files, test_key) -> None:
    data = make_zip(gap_files, compression=zipfile.ZIP_BZIP2)
    assert_fails(check(data, test_key, TEST_KEY_ID), 1, "archive_refused")


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_files_over_one_mebibyte_are_read_in_full(compression, gap_files, rebuilder) -> None:
    """The archive scan keeps small files only; larger ones take another path."""
    lim = json.loads(gap_files[LIMITATIONS])
    lim["items"].append({"code": "long", "text": "0123456789abcdef" * (80 << 10)})
    files = rebuilder.build(gap_files, limitations_bytes=canonical_bytes(lim))
    assert len(files[LIMITATIONS]) > 1 << 20
    result = check(make_zip(files, compression), rebuilder.public, rebuilder.key_id)
    assert isinstance(result, VerifiedPackage)
    assert result.limitations == lim


# ---------------------------------------------------------------------------
# Re-signed with a fresh test key: reaches the checks behind the signature
# ---------------------------------------------------------------------------


def test_rebuilder_produces_a_valid_package(gap_files, rebuilder) -> None:
    """The helper itself must not be the cause of any failure below."""
    files = rebuilder.build(gap_files)
    assert isinstance(check(files, rebuilder.public, rebuilder.key_id), VerifiedPackage)
    zero = rebuilder.build(read_zip(ZERO))
    assert isinstance(check(zero, rebuilder.public, rebuilder.key_id), VerifiedPackage)


def resigned(rebuilder, gap_files, **kwargs: Any):
    return check(rebuilder.build(gap_files, **kwargs), rebuilder.public, rebuilder.key_id)


def test_altered_counts_resigned_fail_at_counts(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["counts"]["proxy_attempts"]["denied"] = 0

    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 11, "count_mismatch")


@pytest.mark.parametrize(
    "edit",
    [
        lambda m: m["counts"]["proxy_attempts"].update(gaps=1),
        lambda m: m["counts"]["proxy_attempts"].update(total=True),
        lambda m: m["counts"]["proxy_attempts"]["denied_by_reason"].update(other=1),
        lambda m: m["counts"]["proxy_attempts"].update(gaps_by_reason={"abandoned": 2}),
        lambda m: m["counts"].update(self_reported=3),
        lambda m: m["population"].update(statement="zero_requests_received"),
        lambda m: m["population"].update(proxy_attempt_count=6),
        lambda m: m["executions_by_origin"].update(proxy_observed_with_attempt_record=3),
        lambda m: m["executions_by_origin"].update(self_reported=1),
        lambda m: m.update(request_hash_schemes=[]),
        lambda m: m["balance"].update(balanced=False),
        lambda m: m["balance"].update(in_flight=1),
    ],
)
def test_count_fields_resigned_fail(edit, gap_files, rebuilder) -> None:
    result = resigned(rebuilder, gap_files, manifest_edit=edit)
    assert not isinstance(result, VerifiedPackage)
    assert result.step == 11, str(result)


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda m: m["sequence"].update(org_window_size=9), "sequence_mismatch"),
        (lambda m: m["sequence"].update(out_of_scope_rows=2), "sequence_mismatch"),
        (lambda m: m["sequence"].update(in_scope_rows=6), "sequence_mismatch"),
        (lambda m: m["sequence"].update(org_sequence_complete=False), "sequence_incomplete"),
    ],
)
def test_sequence_fields_resigned_fail(edit, code: str, gap_files, rebuilder) -> None:
    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 12, code)


def test_null_window_with_records_fails(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["sequence"].update(org_window_first=None, org_window_last=None)

    # Step 9 sees the records' seq outside a null window first.
    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 9, "seq_outside_window")


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda m: m.update(control_trace={"rows": []}), "reserved_control_trace"),
        (lambda m: m.update(schema="specora.other"), "unsupported_schema"),
        (lambda m: m["signing"].update(key_id="someone-else"), "signing_mismatch"),
        (lambda m: m["signing"].update(algorithm="ed448"), "signing_mismatch"),
        (
            lambda m: m["scope"].update(org_id="00000000-0000-0000-0000-000000000000"),
            "org_mismatch",
        ),
        (lambda m: m["scope"].update(period_end=m["scope"]["period_start"]), "empty_period"),
        (lambda m: m["scope"].update(period_start="2026-01-13T09:00:00Z"), "bad_field"),
        (lambda m: m["scope"].update(period_start="2026-02-30T09:00:00.000000Z"), "bad_field"),
        (lambda m: m["scope"].update(extra="x"), "wrong_keys"),
        (lambda m: m.pop("gap_rule"), "wrong_keys"),
        (lambda m: m.update(extra=None), "wrong_keys"),
    ],
)
def test_manifest_document_resigned_fails(edit, code: str, gap_files, rebuilder) -> None:
    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 6, code)


@pytest.mark.parametrize(
    "bytes_edit",
    [
        lambda b: b + b"\n",
        lambda b: b" " + b,
        lambda b: b"\xef\xbb\xbf" + b,
        lambda b: b.replace(b'"in_flight":0', b'"in_flight":0.0'),
        lambda b: b.replace(b'"in_flight":0', b'"in_flight":-0'),
        lambda b: b.replace(b'"in_flight":0', b'"in_flight":0,"in_flight":0'),
        lambda b: b.replace(b'"example-provider"', b'"\\u0065xample-provider"'),
    ],
)
def test_non_canonical_manifest_resigned_fails(bytes_edit, gap_files, rebuilder) -> None:
    assert_fails(
        resigned(rebuilder, gap_files, manifest_bytes_edit=bytes_edit), 6, "non_canonical_json"
    )


def test_files_entry_wrong_resigned_fails(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["files"][LIMITATIONS]["sha256"] = "0" * 64

    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 7, "file_hash_mismatch")


def test_files_with_extra_key_resigned_fails(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["files"][SIGNATURE] = {"bytes": 0, "sha256": "0" * 64}

    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 7, "wrong_keys")


# Record files -----------------------------------------------------------------


def test_reordered_keys_in_a_record_resigned_fail(gap_files, rebuilder) -> None:
    lines = gap_files[PROXY].split(b"\n")[:-1]
    record = json.loads(lines[0])
    lines[0] = json.dumps(dict(reversed(list(record.items()))), separators=(",", ":")).encode()
    proxy_bytes = b"".join(line + b"\n" for line in lines)
    assert_fails(resigned(rebuilder, gap_files, proxy_bytes=proxy_bytes), 8, "non_canonical_json")


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda b: b.replace(b"\n", b"\r\n"), "bad_record_file"),
        (lambda b: b[:-1], "bad_record_file"),
        (lambda b: b + b"\n", "bad_record_file"),
        (lambda b: b.replace(b"\n", b"\n\n", 1), "bad_record_file"),
        (lambda b: b.replace(b'"input_tokens":106', b'"input_tokens":106.0'), "non_canonical_json"),
        (lambda b: b.replace(b'"input_tokens":106', b'"input_tokens":1e2'), "non_canonical_json"),
        (
            lambda b: b.replace(b'"input_tokens":106', b'"input_tokens":9007199254740992'),
            "non_canonical_json",
        ),
        (
            lambda b: b.replace(b'"input_tokens":106', b'"input_tokens":106,"input_tokens":106'),
            "non_canonical_json",
        ),
        (
            lambda b: b.replace(b'"example-agent"', b'"example-agent\\ud800"', 1),
            "non_canonical_json",
        ),
        (lambda b: b.replace(b"example-agent", "exámple-agent".encode(), 1), "non_canonical_json"),
    ],
)
def test_record_file_format_resigned_fails(edit, code: str, gap_files, rebuilder) -> None:
    assert_fails(resigned(rebuilder, gap_files, proxy_bytes=edit(gap_files[PROXY])), 8, code)


def test_record_id_differs_from_index_resigned_fails(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["records"]["proxy_attempts"][2]["record_id"] = m["records"]["proxy_attempts"][3][
            "record_id"
        ]

    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 8, "record_id_mismatch")


def test_index_position_wrong_resigned_fails(gap_files, rebuilder) -> None:
    def edit(m: dict[str, Any]) -> None:
        m["records"]["self_reported"][1]["position"] = 1

    assert_fails(resigned(rebuilder, gap_files, manifest_edit=edit), 8, "record_position_mismatch")


def test_record_position_wrong_resigned_fails(gap_files, gap_records, rebuilder) -> None:
    proxy, _ = gap_records
    proxy = deep(proxy)
    proxy[0], proxy[1] = proxy[1], proxy[0]  # positions now 2, 1
    assert_fails(resigned(rebuilder, gap_files, proxy=proxy), 8, "record_position_mismatch")


# Proxy attempt records ---------------------------------------------------------


def _proxy_case(gap_files, gap_records, rebuilder, mutate) -> Any:
    proxy, _ = gap_records
    proxy = deep(proxy)
    mutate(proxy)
    return resigned(rebuilder, gap_files, proxy=proxy)


def _swap_seq(p: list[dict[str, Any]]) -> None:
    p[0]["seq"], p[1]["seq"] = p[1]["seq"], p[0]["seq"]


def _first_ledger(p: list[dict[str, Any]]) -> dict[str, Any]:
    return next(r for r in p if r["ledger_entry"])["ledger_entry"]


def _first(p: list[dict[str, Any]], outcome: str) -> dict[str, Any]:
    return next(r for r in p if r["outcome"] == outcome)


PROXY_CASES = {
    "seq_not_increasing": (_swap_seq, "seq_not_increasing"),
    "seq_repeated": (lambda p: p[1].update(seq=p[0]["seq"]), "seq_not_increasing"),
    "seq_outside_window": (lambda p: p[-1].update(seq=200), "seq_outside_window"),
    "before_period": (
        lambda p: p[0].update(attempted_at="2026-01-13T08:59:59.999999Z"),
        "outside_period",
    ),
    "at_period_end": (
        lambda p: p[-1].update(attempted_at="2026-01-13T10:00:00.000000Z"),
        "outside_period",
    ),
    "other_agent": (lambda p: p[0].update(agent_name="other-agent"), "scope_mismatch"),
    "other_provider": (lambda p: p[0].update(provider="another-provider"), "scope_mismatch"),
    "wrong_kind": (lambda p: p[0].update(record_kind="self_reported_execution"), "bad_record_kind"),
    "extra_key": (lambda p: p[0].update(note="x"), "wrong_keys"),
    "unknown_outcome": (lambda p: p[0].update(outcome="lost"), "bad_outcome"),
    "sealed_without_ledger": (
        lambda p: _first(p, "sealed").update(ledger_entry=None),
        "outcome_rule",
    ),
    "sealed_without_execution": (
        lambda p: _first(p, "sealed").update(execution=None),
        "outcome_rule",
    ),
    "sealed_self_reported_origin": (
        lambda p: _first(p, "sealed")["execution"].update(origin="self_reported"),
        "outcome_rule",
    ),
    "denied_with_ledger": (
        lambda p: _first(p, "denied").update(ledger_entry=_first(p, "sealed")["ledger_entry"]),
        "outcome_rule",
    ),
    "denied_without_reason": (
        lambda p: _first(p, "denied").update(outcome_reason=None),
        "outcome_rule",
    ),
    "abandoned_recorded": (
        lambda p: _first(p, "abandoned").update(outcome_recorded=True),
        "outcome_rule",
    ),
    "abandoned_other_reason": (
        lambda p: _first(p, "abandoned").update(outcome_reason="timeout"),
        "outcome_rule",
    ),
    "abandoned_with_outcome_at": (
        lambda p: _first(p, "abandoned").update(outcome_at="2026-01-13T09:20:00.000000Z"),
        "outcome_rule",
    ),
    "sealed_without_outcome_at": (
        lambda p: _first(p, "sealed").update(outcome_at=None),
        "outcome_rule",
    ),
    "half_request_hash": (lambda p: p[0].update(request_hash=None), "bad_field"),
    "bad_decision_id": (
        lambda p: p[0].update(decision_id=p[0]["decision_id"].upper()),
        "bad_field",
    ),
    "origin_not_text": (
        lambda p: _first(p, "sealed")["execution"].update(origin=["proxy_observed"]),
        "bad_field",
    ),
    "outcome_not_text": (lambda p: p[0].update(outcome={}), "bad_outcome"),
    "chain_hash": (
        lambda p: _first_ledger(p).update(chain_hash="0" * 64),
        "ledger_chain_hash_mismatch",
    ),
    "sealed_sha256": (
        lambda p: _first_ledger(p).update(sealed_sha256="0" * 64),
        "ledger_seal_mismatch",
    ),
    "ledger_position": (
        lambda p: _first_ledger(p).update(ledger_position=2),
        "ledger_chain_hash_mismatch",
    ),
    "ledger_recorded_at": (
        lambda p: _first_ledger(p).update(recorded_at="2026-01-13T09:02:02.250000Z"),
        "bad_ledger_entry",
    ),
    "ledger_org": (
        lambda p: _first_ledger(p).update(org_id="00000000-0000-0000-0000-000000000000"),
        "ledger_org_mismatch",
    ),
    "ledger_type": (
        lambda p: _first_ledger(p).update(artifact_type="decision_artifact"),
        "ledger_artifact_type_mismatch",
    ),
    "ledger_source": (
        lambda p: _first_ledger(p).update(
            source_artifact_id="00000000-0000-0000-0000-000000000000"
        ),
        "ledger_source_mismatch",
    ),
    "ledger_reference": (
        lambda p: _first_ledger(p)["artifact_reference"].update(artifact_sha256="0" * 64),
        "ledger_reference_mismatch",
    ),
    "ledger_reference_non_string": (
        lambda p: _first_ledger(p)["artifact_reference"].update(schema_version=1),
        "ledger_reference_mismatch",
    ),
}


@pytest.mark.parametrize("case", sorted(PROXY_CASES))
def test_proxy_record_rule_resigned_fails(case: str, gap_files, gap_records, rebuilder) -> None:
    mutate, code = PROXY_CASES[case]
    assert_fails(_proxy_case(gap_files, gap_records, rebuilder, mutate), 9, code)


def test_ledger_entry_with_recomputed_hashes_passes(gap_files, gap_records, rebuilder) -> None:
    """The chain and seal checks use the spec's formulas: recomputing them for a
    changed entry with those formulas makes the entry consistent again."""
    proxy, _ = gap_records
    proxy = deep(proxy)
    le = _first_ledger(proxy)
    le["governance_domain"] = "changed_domain"
    chain = {
        "artifact_sha256": le["artifact_sha256"],
        "artifact_type": le["artifact_type"],
        "governance_domain": le["governance_domain"],
        "ledger_position": le["ledger_position"],
        "previous_evidence_hash": le["previous_evidence_hash"] or "GENESIS",
        "timestamp_iso": le["chain_timestamp"],
    }
    le["chain_hash"] = hashlib.sha256(canonical_bytes(chain)).hexdigest()
    seal = {k: le[k] for k in le if k not in ("sealed_sha256", "chain_timestamp")}
    seal["recorded_at"] = le["chain_timestamp"]
    seal = {k: v for k, v in seal.items() if v is not None}
    le["sealed_sha256"] = hashlib.sha256(canonical_bytes(seal)).hexdigest()
    assert isinstance(resigned(rebuilder, gap_files, proxy=proxy), VerifiedPackage)


# Self-reported records ---------------------------------------------------------

SELF_CASES = {
    "out_of_order": (lambda s: s.reverse(), "order_violation"),
    "same_record_twice": (lambda s: s[1].update(deep(s[0])), "order_violation"),
    "origin": (lambda s: s[0]["execution"].update(origin="proxy_observed"), "bad_field"),
    "record_id": (lambda s: s[0].update(record_id=s[1]["record_id"]), "bad_field"),
    "provider": (lambda s: s[0]["execution"].update(provider="another-provider"), "scope_mismatch"),
    "actor_agent": (lambda s: s[0]["actor"].update(agent_name="other"), "scope_mismatch"),
    "created_after_period": (
        lambda s: s[-1]["execution"].update(created_at="2026-01-13T10:00:00.000000Z"),
        "outside_period",
    ),
    "authorization_missing": (lambda s: s[0].update(authorization=None), "bad_field"),
    "kind": (lambda s: s[0].update(record_kind="proxy_attempt"), "bad_record_kind"),
    "ledger_seal": (
        lambda s: s[0]["ledger_entry"].update(sealed_sha256="f" * 64),
        "ledger_seal_mismatch",
    ),
    "tokens_not_int": (lambda s: s[0]["execution"].update(input_tokens="21"), "bad_field"),
}


@pytest.mark.parametrize("case", sorted(SELF_CASES))
def test_self_reported_rule_resigned_fails(case: str, gap_files, gap_records, rebuilder) -> None:
    mutate, code = SELF_CASES[case]
    _, self_reported = gap_records
    self_reported = deep(self_reported)
    mutate(self_reported)
    for i, r in enumerate(self_reported, start=1):
        r["position"] = i
    result = resigned(rebuilder, gap_files, self_reported=self_reported)
    assert not isinstance(result, VerifiedPackage)
    assert result.step == 10, str(result)
    assert result.code == code, str(result)


# Signature document ------------------------------------------------------------


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda s: s.update(supersede_reason=None), "bad_correction_fields"),
        (lambda s: s.update(supersedes_package_id=None), "bad_correction_fields"),
        (lambda s: s.update(supersede_reason=""), "bad_field"),
        (lambda s: s.update(schema="specora.evidence-package-signature/v2"), "unsupported_schema"),
        (lambda s: s.update(algorithm="ed448"), "unsupported_algorithm"),
        (lambda s: s.update(signed_at="2026-12-15T12:00:00.000000Z"), "bad_field"),
        (lambda s: s.update(package_id="not-a-uuid"), "bad_field"),
        (lambda s: s.update(public_key="AAAA"), "wrong_keys"),
        (lambda s: s.pop("signed_at"), "wrong_keys"),
    ],
)
def test_signature_document_resigned_fails(edit, code: str, gap_files, rebuilder) -> None:
    assert_fails(resigned(rebuilder, gap_files, signature_edit=edit), 2, code)


def test_signature_over_different_bytes_fails(gap_files, rebuilder) -> None:
    """A signature made over the envelope before one field changed."""
    files = rebuilder.build(gap_files)
    sig = json.loads(files[SIGNATURE])
    sig["signed_at"] = "2027-01-01T00:00:00Z"
    files[SIGNATURE] = canonical_bytes(sig)
    assert_fails(check(files, rebuilder.public, rebuilder.key_id), 4, "signature_invalid")


# Limitations -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("limitations", "code"),
    [
        ({"schema": "specora.evidence-package-limitations/v2", "items": []}, "unsupported_schema"),
        (
            {"schema": "specora.evidence-package-limitations/v1", "items": [{"text": "x"}]},
            "bad_limitation",
        ),
        (
            {
                "schema": "specora.evidence-package-limitations/v1",
                "items": [{"code": 1, "text": "x"}],
            },
            "bad_limitation",
        ),
        (
            {"schema": "specora.evidence-package-limitations/v1", "items": [{"code": "x"}]},
            "bad_limitation",
        ),
        ({"schema": "specora.evidence-package-limitations/v1", "items": {}}, "wrong_type"),
        (
            {"schema": "specora.evidence-package-limitations/v1", "items": [], "more": 1},
            "wrong_keys",
        ),
    ],
)
def test_limitations_resigned_fail(limitations, code: str, gap_files, rebuilder) -> None:
    result = resigned(rebuilder, gap_files, limitations_bytes=canonical_bytes(limitations))
    assert_fails(result, 13, code)


def test_unknown_limitation_code_is_shown_not_refused(gap_files, rebuilder) -> None:
    lim = json.loads(gap_files[LIMITATIONS])
    lim["items"].append({"code": "new_in_a_later_release", "text": "Shown in full."})
    result = resigned(rebuilder, gap_files, limitations_bytes=canonical_bytes(lim))
    assert isinstance(result, VerifiedPackage)
    assert result.unknown_limitation_codes == ["new_in_a_later_release"]


def test_the_format_document_lists_every_limitation_code() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs" / "evidence-package-v1.md").read_text(
        encoding="utf-8"
    )
    section = text.split("## 8. `limitations.json`")[1].split("\n## 9.")[0]
    listed = re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.MULTILINE)
    assert sorted(listed) == sorted(LIMITATION_CODES_V1)


def test_the_policy_check_vector_carries_every_limitation_code_and_case() -> None:
    package = read_zip(VECTORS / "valid" / "policy-check.zip")
    result = check(package, public_key(TEST_KEY_PATH), TEST_KEY_ID)
    assert isinstance(result, VerifiedPackage)
    assert {i["code"] for i in result.limitations["items"]} == LIMITATION_CODES_V1
    assert result.unknown_limitation_codes == []
    cases = [
        [
            (c["result"], c.get("event_write"))
            for c in record["authorization"]["checks"]
            if c["name"] == "governance_policy_record"
        ]
        for record in lines_of(package[PROXY])
    ]
    assert cases == [[], [("error", None)], [("violation_recorded", "not_confirmed")]]


def test_zero_package_with_a_record_resigned_fails(rebuilder) -> None:
    zero = read_zip(ZERO)
    gap_proxy = lines_of(read_zip(GAPS)[PROXY])
    record = deep(gap_proxy[1])  # the denied record: no ledger entry to re-anchor
    record["position"] = 1
    record["attempted_at"] = "2026-01-14T09:10:00.000000Z"
    files = rebuilder.build(zero, proxy=[record])
    # The window is null in the zero manifest, so the record's seq is outside it.
    assert_fails(check(files, rebuilder.public, rebuilder.key_id), 9, "seq_outside_window")


def test_signature_base64_is_not_reused_across_keys(gap_files, rebuilder) -> None:
    """Same envelope, signature copied from the example: the fresh key rejects it."""
    files = rebuilder.build(gap_files)
    sig = json.loads(files[SIGNATURE])
    sig["signature"] = json.loads(gap_files[SIGNATURE])["signature"]
    files[SIGNATURE] = canonical_bytes(sig)
    assert_fails(check(files, rebuilder.public, rebuilder.key_id), 4, "signature_invalid")
    assert base64.b64decode(sig["signature"])  # still well-formed


def test_jsonl_helper_matches_example_bytes(gap_files) -> None:
    """The test helper writes record files byte for byte like the examples."""
    assert jsonl(lines_of(gap_files[PROXY])) == gap_files[PROXY]
    assert jsonl(lines_of(gap_files[SELF])) == gap_files[SELF]
