"""Tests for the regulatory export attestation verifier (library).

Pairs with ``specora_verify/regulatory_export.py``. The golden vector under
``vectors/regulatory-export/`` was sealed and signed by the reference
implementation, so a VERIFIED verdict here means the two implementations
agree on the seal and on the signed envelope byte for byte. The tamper
cases are built by mutating that vector.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from specora_verify.errors import VerificationError
from specora_verify.regulatory_export import (
    ATTESTATION_SCHEMA,
    KEY_STATUSES,
    REJECTED_FIELDS,
    SEALED_FIELDS,
    PublishedKey,
    attestation_signing_bytes,
    build_attestation_envelope,
    check_export_contents,
    recompute_export_seal,
    select_public_key,
    verify_regulatory_export,
)

pytest.importorskip("cryptography")

VECTORS_DIR = (
    Path(__file__).resolve().parents[1] / "specora_verify" / "vectors" / "regulatory-export"
)
KEY_ID = "synthetic-test-key-1"


def _load(name: str) -> Any:
    return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    data: dict[str, Any] = _load("expected.json")
    return data


@pytest.fixture
def export() -> dict[str, Any]:
    data: dict[str, Any] = _load("export.json")
    return data


@pytest.fixture(scope="module")
def public_key(expected: dict[str, Any]) -> str:
    key: str = expected["public_key_base64"]
    return key


@pytest.fixture
def keys_document() -> dict[str, Any]:
    data: dict[str, Any] = _load("public-keys.json")
    return data


def _verify(export: dict[str, Any], public_key: str | PublishedKey) -> Any:
    return verify_regulatory_export(export, public_key=public_key)


def _published(keys_document: dict[str, Any], **changes: Any) -> PublishedKey:
    return replace(select_public_key(keys_document, KEY_ID), **changes)


class TestGoldenVector:
    def test_vector_is_marked_synthetic(self, expected: dict[str, Any]) -> None:
        assert expected["kind"] == "synthetic-vector"
        assert expected["marker"] == "synthetic-not-issued-by-specora"

    def test_expected_verdict(self, export: dict[str, Any], expected: dict[str, Any]) -> None:
        assert expected["expectation"] == "VERIFIED"
        assert _verify(export, expected["public_key_base64"]).verdict == expected["expectation"]

    def test_seal_recomputes_to_reference_value(
        self, export: dict[str, Any], expected: dict[str, Any]
    ) -> None:
        assert recompute_export_seal(export) == expected["export_sha256"]
        assert export["export_sha256"] == expected["export_sha256"]

    def test_signing_bytes_match_reference(
        self, export: dict[str, Any], expected: dict[str, Any]
    ) -> None:
        assert attestation_signing_bytes(export) == expected["signing_bytes"].encode("utf-8")

    def test_verified_with_base64_key(self, export: dict[str, Any], public_key: str) -> None:
        result = _verify(export, public_key)
        assert result.valid, result.reason
        assert result.verdict == "VERIFIED"
        assert result.limitations == []
        assert result.export_id == export["export_id"]
        assert result.org_id == export["org_id"]
        assert result.key_id == KEY_ID
        assert result.signed_at == "2026-02-02T09:15:00Z"
        assert result.key_status is None

    def test_verified_with_pem_key(self, export: dict[str, Any]) -> None:
        pem = (VECTORS_DIR / "public-key.pem").read_text(encoding="utf-8")
        assert _verify(export, pem).verdict == "VERIFIED"

    def test_verified_with_hex_and_raw_key(self, export: dict[str, Any], public_key: str) -> None:
        raw = base64.b64decode(public_key)
        assert _verify(export, raw.hex()).verdict == "VERIFIED"
        assert verify_regulatory_export(export, public_key=raw).verdict == "VERIFIED"

    def test_verified_with_key_from_public_keys_document(
        self, export: dict[str, Any], keys_document: dict[str, Any]
    ) -> None:
        result = _verify(export, select_public_key(keys_document, KEY_ID))
        assert result.verdict == "VERIFIED"
        assert result.key_status == "active"

    def test_envelope_schema(self, export: dict[str, Any]) -> None:
        envelope = build_attestation_envelope(export)
        assert envelope["schema"] == ATTESTATION_SCHEMA
        assert envelope["algorithm"] == "ed25519"
        assert set(envelope) == {
            "schema",
            "export_id",
            "org_id",
            "export_sha256",
            "key_id",
            "algorithm",
            "signed_at",
        }

    def test_contents_check_passes_untouched_vector(self, export: dict[str, Any]) -> None:
        assert check_export_contents(export) is None


class TestNoVacuousPass:
    @pytest.mark.parametrize("value", [None, ""])
    def test_unattested_export_fails(
        self, export: dict[str, Any], public_key: str, value: str | None
    ) -> None:
        export["attestation_signature"] = value
        result = _verify(export, public_key)
        assert (result.valid, result.verdict) == (False, "FAILED")
        assert result.reason == "export is not attested"

    def test_missing_signature_field_fails(self, export: dict[str, Any], public_key: str) -> None:
        del export["attestation_signature"]
        assert _verify(export, public_key).verdict == "FAILED"

    @pytest.mark.parametrize("value", [[], "x", 1, None])
    def test_non_object_fails(self, public_key: str, value: Any) -> None:
        result = verify_regulatory_export(value, public_key=public_key)
        assert result.verdict == "FAILED"
        assert result.reason == "export must be a JSON object"

    def test_wrong_key_fails(self, export: dict[str, Any], public_key: str) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        other = Ed25519PrivateKey.generate().public_key()
        other_b64 = base64.b64encode(other.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        assert other_b64 != public_key
        result = _verify(export, other_b64)
        assert result.verdict == "FAILED"
        assert result.reason == "signature does not verify"


def _first_control(export: dict[str, Any]) -> dict[str, Any]:
    control: dict[str, Any] = next(iter(export["control_mapping"]["controls"].values()))
    return control


def _control_with_missing_field(export: dict[str, Any]) -> dict[str, Any]:
    control: dict[str, Any] = next(
        c for c in export["control_mapping"]["controls"].values() if c["fields_missing"]
    )
    return control


class TestRejectedFields:
    @pytest.mark.parametrize("name", list(REJECTED_FIELDS))
    @pytest.mark.parametrize("value", [1.0, 0, None])
    def test_score_or_count_added_to_a_genuine_export_fails(
        self, export: dict[str, Any], public_key: str, name: str, value: Any
    ) -> None:
        # Outside the seal, so the signature alone would not catch it.
        export[name] = value
        result = _verify(export, public_key)
        assert result.verdict == "FAILED"
        assert result.reason == f"export carries fields that are not part of the v1 format: {name}"

    def test_all_rejected_fields_are_named(self, export: dict[str, Any], public_key: str) -> None:
        for name in REJECTED_FIELDS:
            export[name] = 0
        reason = _verify(export, public_key).reason
        assert reason is not None
        for name in REJECTED_FIELDS:
            assert name in reason

    def test_rejected_fields_are_not_sealed(self) -> None:
        assert set(REJECTED_FIELDS).isdisjoint(SEALED_FIELDS)

    def test_vector_carries_field_coverage_only(self, export: dict[str, Any]) -> None:
        mapping = export["control_mapping"]
        assert mapping["basis"] == "field_presence"
        assert set(REJECTED_FIELDS).isdisjoint(export)
        assert "summary" not in mapping
        for control in mapping["controls"].values():
            assert "status" not in control
            assert sorted(control["fields_present"] + control["fields_missing"]) == sorted(
                control["evidence_fields"]
            )


class TestSealedFieldTampering:
    @pytest.mark.parametrize(
        ("name", "new_value"),
        [
            ("industry", "finance"),
            ("framework", "soc2"),
            ("framework_version", "2.0"),
            ("period_start", "2025-12-31T00:00:00Z"),
            ("period_end", "2026-02-28T00:00:00Z"),
            ("source_bundle_ids", ["00000000-0000-4000-8000-0000000000b1"]),
        ],
    )
    def test_editing_a_sealed_field_fails(
        self, export: dict[str, Any], public_key: str, name: str, new_value: Any
    ) -> None:
        assert name in SEALED_FIELDS
        export[name] = new_value
        result = _verify(export, public_key)
        assert result.verdict == "FAILED"
        assert result.reason == "export content does not match its seal"

    def test_moving_a_field_from_missing_to_present_fails(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        control = _control_with_missing_field(export)
        control["fields_present"].append(control["fields_missing"].pop())
        assert _verify(export, public_key).reason == "export content does not match its seal"

    def test_adding_a_status_inside_control_mapping_fails(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        _first_control(export)["status"] = "satisfied"
        assert _verify(export, public_key).reason == "export content does not match its seal"

    def test_adding_a_summary_inside_control_mapping_fails(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["control_mapping"]["summary"] = {"compliance_score": 100.0}
        assert _verify(export, public_key).reason == "export content does not match its seal"

    def test_editing_the_basis_note_fails(self, export: dict[str, Any], public_key: str) -> None:
        export["control_mapping"]["note"] = "All controls are satisfied."
        assert _verify(export, public_key).reason == "export content does not match its seal"

    def test_dropping_a_sealed_field_fails(self, export: dict[str, Any], public_key: str) -> None:
        del export["control_mapping"]
        assert _verify(export, public_key).verdict == "FAILED"

    def test_string_list_order_is_not_significant(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        # The seal sorts lists of strings, so order changes are not tampering.
        export["source_bundle_ids"].reverse()
        _first_control(export)["evidence_fields"].reverse()
        assert _verify(export, public_key).verdict == "VERIFIED"

    def test_same_instant_other_offset_still_verifies(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["period_start"] = "2026-01-01T02:00:00+02:00"
        assert _verify(export, public_key).verdict == "VERIFIED"

    def test_unsealed_field_change_does_not_affect_verdict(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        # Documented: fields outside the seal are not covered.
        export["created_at"] = "2030-01-01T00:00:00Z"
        assert _verify(export, public_key).verdict == "VERIFIED"


class TestEnvelopeTampering:
    @pytest.mark.parametrize(
        ("name", "new_value"),
        [
            ("attestation_key_id", "synthetic-test-key-2"),
            ("attested_at", "2026-02-02T09:15:01Z"),
        ],
    )
    def test_editing_an_envelope_field_fails(
        self, export: dict[str, Any], public_key: str, name: str, new_value: str
    ) -> None:
        export[name] = new_value
        result = _verify(export, public_key)
        assert result.verdict == "FAILED"
        assert result.reason == "signature does not verify"

    def test_reseal_without_resign_fails(self, export: dict[str, Any], public_key: str) -> None:
        # An attacker who edits content and recomputes the seal still needs the key.
        _first_control(export)["fields_missing"] = []
        export["export_sha256"] = recompute_export_seal(export)
        result = _verify(export, public_key)
        assert result.verdict == "FAILED"
        assert result.reason == "signature does not verify"

    def test_moving_attestation_to_another_export_fails(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["export_id"] = "00000000-0000-4000-8000-0000000000e2"
        export["export_sha256"] = recompute_export_seal(export)
        assert _verify(export, public_key).reason == "signature does not verify"

    def test_flipped_signature_byte_fails(self, export: dict[str, Any], public_key: str) -> None:
        raw = bytearray(base64.b64decode(export["attestation_signature"]))
        raw[0] ^= 0x01
        export["attestation_signature"] = base64.b64encode(bytes(raw)).decode()
        assert _verify(export, public_key).reason == "signature does not verify"


class TestStrictParsing:
    @pytest.mark.parametrize(
        ("name", "value", "reason"),
        [
            ("attested_at", "2026-02-02T09:15:00", "attested_at must include a UTC offset"),
            ("attested_at", "2026-02-02T09:15:00.5Z", "attested_at must be whole seconds"),
            ("attested_at", "2026-02-02T09:15:00.000Z", "attested_at must be whole seconds"),
            ("attested_at", "yesterday", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-02", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-02 09:15:00Z", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-02T09:15Z", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-02T09:15:00Z\n", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-02t09:15:00z", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "20260202T091500Z", "attested_at is not an RFC 3339 timestamp"),
            ("attested_at", "2026-02-30T09:15:00Z", "attested_at is not an RFC 3339 timestamp"),
            (
                "attested_at",
                "٢026-02-02T09:15:00Z",
                "attested_at is not an RFC 3339 timestamp",
            ),
            ("period_start", "2026-01-01T00:00:00", "period_start must include a UTC offset"),
            (
                "period_end",
                "2026-01-31T23:59:59.9999999Z",
                "period_end is not an RFC 3339 timestamp",
            ),
            ("attestation_key_id", "", "attestation_key_id missing or empty"),
            (
                "export_id",
                "00000000-0000-4000-8000-0000000000E1",
                "export_id must be a lowercase hyphenated UUID",
            ),
            (
                "export_id",
                "{00000000-0000-4000-8000-0000000000e1}",
                "export_id must be a lowercase hyphenated UUID",
            ),
            ("org_id", "not-a-uuid", "org_id is not a UUID"),
            (
                "export_sha256",
                "42EB4704F84CDC22F5F04A59AD349ACDE1C2C92D7EE1DD37C2642F41029B70B3",
                "export_sha256 must be 64 lowercase hex characters",
            ),
            ("attestation_signature", "not base64!", "attestation_signature is not valid base64"),
            ("attestation_signature", "AAAA", "attestation_signature must be 64 bytes"),
        ],
    )
    def test_malformed_input_fails_with_reason(
        self, export: dict[str, Any], public_key: str, name: str, value: str, reason: str
    ) -> None:
        export[name] = value
        result = _verify(export, public_key)
        assert result.verdict == "FAILED"
        assert result.reason == reason

    def test_unloadable_key_is_an_error_not_a_verdict(self, export: dict[str, Any]) -> None:
        with pytest.raises(VerificationError):
            _verify(export, "not a key")

    def test_small_order_key_is_refused(self, export: dict[str, Any]) -> None:
        identity = bytes([1]) + bytes(31)
        with pytest.raises(VerificationError, match="small order"):
            _verify(export, base64.b64encode(identity).decode())


class TestPublishedKey:
    def test_revoked_key_fails(self, export: dict[str, Any], keys_document: dict[str, Any]) -> None:
        result = _verify(export, _published(keys_document, status="revoked"))
        assert result.verdict == "FAILED"
        assert result.key_status == "revoked"
        assert result.reason is not None and "revoked" in result.reason

    def test_retired_key_is_limited(
        self, export: dict[str, Any], keys_document: dict[str, Any]
    ) -> None:
        result = _verify(export, _published(keys_document, status="retired"))
        assert (result.valid, result.verdict) == (True, "VERIFIED_LIMITED")
        assert result.limitations == ["key_retired"]

    def test_retired_key_with_bad_signature_still_fails(
        self, export: dict[str, Any], keys_document: dict[str, Any]
    ) -> None:
        export["attested_at"] = "2026-02-02T09:15:01Z"
        result = _verify(export, _published(keys_document, status="retired"))
        assert result.verdict == "FAILED"

    @pytest.mark.parametrize(
        ("bound", "moment", "word"),
        [
            ("not_before", datetime(2026, 2, 2, 9, 15, 1, tzinfo=UTC), "not_before"),
            ("not_after", datetime(2026, 2, 2, 9, 14, 59, tzinfo=UTC), "not_after"),
        ],
    )
    def test_attestation_outside_key_window_fails(
        self,
        export: dict[str, Any],
        keys_document: dict[str, Any],
        bound: str,
        moment: datetime,
        word: str,
    ) -> None:
        result = _verify(export, _published(keys_document, **{bound: moment}))
        assert result.verdict == "FAILED"
        assert result.reason is not None and word in result.reason

    def test_attestation_on_window_edges_verifies(
        self, export: dict[str, Any], keys_document: dict[str, Any]
    ) -> None:
        moment = datetime(2026, 2, 2, 9, 15, 0, tzinfo=UTC)
        key = _published(keys_document, not_before=moment, not_after=moment)
        assert _verify(export, key).verdict == "VERIFIED"

    def test_key_for_another_id_is_a_caller_error(
        self, export: dict[str, Any], keys_document: dict[str, Any]
    ) -> None:
        with pytest.raises(ValueError, match="attested with"):
            _verify(export, _published(keys_document, public_key_id="other"))


class TestSelectPublicKey:
    def test_revoked_key_is_returned_with_its_status(self, keys_document: dict[str, Any]) -> None:
        key = select_public_key(keys_document, "synthetic-retired-key-0")
        assert key.status == "revoked"

    def test_unknown_key_refused(self, keys_document: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="no key"):
            select_public_key(keys_document, "nope")

    @pytest.mark.parametrize("algorithm", ["rsa", "ED25519", None])
    def test_key_not_stated_ed25519_refused(
        self, keys_document: dict[str, Any], algorithm: str | None
    ) -> None:
        entry = keys_document["keys"][0]
        if algorithm is None:
            del entry["algorithm"]
        else:
            entry["algorithm"] = algorithm
        with pytest.raises(ValueError, match="Ed25519"):
            select_public_key(keys_document, KEY_ID)

    @pytest.mark.parametrize("status", ["suspended", "ACTIVE", "", None, 1])
    def test_unknown_or_missing_status_refused(
        self, keys_document: dict[str, Any], status: Any
    ) -> None:
        entry = keys_document["keys"][0]
        if status is None:
            del entry["status"]
        else:
            entry["status"] = status
        with pytest.raises(ValueError, match="status"):
            select_public_key(keys_document, KEY_ID)

    def test_statuses(self) -> None:
        assert KEY_STATUSES == ("active", "retired", "revoked")

    @pytest.mark.parametrize("value", [None, "", "   ", 5])
    def test_key_without_public_key_refused(
        self, keys_document: dict[str, Any], value: Any
    ) -> None:
        keys_document["keys"][0]["public_key"] = value
        with pytest.raises(ValueError, match="no public_key"):
            select_public_key(keys_document, KEY_ID)

    def test_repeated_key_id_refused(self, keys_document: dict[str, Any]) -> None:
        keys_document["keys"].append(copy.deepcopy(keys_document["keys"][0]))
        with pytest.raises(ValueError, match="more than once"):
            select_public_key(keys_document, KEY_ID)

    @pytest.mark.parametrize("document", [{}, [], {"keys": {}}, {"keys": None}, "keys"])
    def test_document_without_keys_list_refused(self, document: Any) -> None:
        with pytest.raises(ValueError, match="'keys'"):
            select_public_key(document, KEY_ID)

    @pytest.mark.parametrize("entry", ["k", 1, None, {"public_key_id": ""}, {"status": "active"}])
    def test_malformed_entry_refused(self, keys_document: dict[str, Any], entry: Any) -> None:
        keys_document["keys"].append(entry)
        with pytest.raises(ValueError, match="entry 2"):
            select_public_key(keys_document, KEY_ID)

    def test_validity_bounds_are_parsed(self, keys_document: dict[str, Any]) -> None:
        entry = keys_document["keys"][0]
        entry["not_before"] = "2026-01-01T00:00:00Z"
        entry["not_after"] = None
        key = select_public_key(keys_document, KEY_ID)
        assert key.not_before == datetime(2026, 1, 1, tzinfo=UTC)
        assert key.not_after is None

    @pytest.mark.parametrize("value", ["2026-01-01T00:00:00", "soon", 0])
    def test_malformed_validity_bound_refused(
        self, keys_document: dict[str, Any], value: Any
    ) -> None:
        keys_document["keys"][0]["not_after"] = value
        with pytest.raises(ValueError, match="not_after"):
            select_public_key(keys_document, KEY_ID)


def test_vector_files_are_not_mutated_between_tests(export: dict[str, Any]) -> None:
    pristine = copy.deepcopy(_load("export.json"))
    assert export == pristine
