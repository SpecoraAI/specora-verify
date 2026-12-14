"""Tests for the regulatory export attestation verifier.

Pairs with ``specora_verify/regulatory_export.py``. The golden vector under
``vectors/regulatory-export/`` was sealed and signed by the platform
reference implementation, so a PASS here means the two implementations agree
on the seal and on the signed envelope byte for byte. The tamper cases are
built by mutating that vector.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from specora_verify.errors import VerificationError
from specora_verify.regulatory_export import (
    ATTESTATION_SCHEMA,
    REJECTED_FIELDS,
    SEALED_FIELDS,
    attestation_signing_bytes,
    build_attestation_envelope,
    recompute_export_seal,
    select_public_key,
    verify_regulatory_export,
)

VECTORS_DIR = (
    Path(__file__).resolve().parents[1] / "specora_verify" / "vectors" / "regulatory-export"
)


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


def _verify(export: dict[str, Any], public_key: str) -> Any:
    return verify_regulatory_export(export, public_key=public_key)


class TestGoldenVector:
    def test_vector_is_marked_synthetic(self, expected: dict[str, Any]) -> None:
        assert expected["kind"] == "synthetic-vector"
        assert expected["marker"] == "synthetic-not-issued-by-specora"

    def test_seal_recomputes_to_platform_value(
        self, export: dict[str, Any], expected: dict[str, Any]
    ) -> None:
        assert recompute_export_seal(export) == expected["export_sha256"]
        assert export["export_sha256"] == expected["export_sha256"]

    def test_signing_bytes_match_platform(
        self, export: dict[str, Any], expected: dict[str, Any]
    ) -> None:
        assert attestation_signing_bytes(export) == expected["signing_bytes"].encode("utf-8")

    def test_passes_with_base64_key(self, export: dict[str, Any], public_key: str) -> None:
        result = _verify(export, public_key)
        assert result.valid, result.reason
        assert result.export_id == export["export_id"]
        assert result.org_id == export["org_id"]
        assert result.key_id == "synthetic-test-key-1"
        assert result.signed_at == "2026-02-02T09:15:00Z"

    def test_passes_with_pem_key(self, export: dict[str, Any]) -> None:
        pem = (VECTORS_DIR / "public-key.pem").read_text(encoding="utf-8")
        assert _verify(export, pem).valid

    def test_passes_with_key_from_public_keys_document(self, export: dict[str, Any]) -> None:
        key = select_public_key(_load("public-keys.json"), export["attestation_key_id"])
        assert _verify(export, key).valid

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


class TestNoVacuousPass:
    @pytest.mark.parametrize("value", [None, ""])
    def test_unattested_export_fails(
        self, export: dict[str, Any], public_key: str, value: str | None
    ) -> None:
        export["attestation_signature"] = value
        result = _verify(export, public_key)
        assert not result.valid
        assert result.reason == "export is not attested"

    def test_missing_signature_field_fails(self, export: dict[str, Any], public_key: str) -> None:
        del export["attestation_signature"]
        assert not _verify(export, public_key).valid

    def test_non_object_fails(self, public_key: str) -> None:
        result = verify_regulatory_export([], public_key=public_key)  # type: ignore[arg-type]
        assert not result.valid

    def test_wrong_key_fails(self, export: dict[str, Any], public_key: str) -> None:
        import base64

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        other = Ed25519PrivateKey.generate().public_key()
        other_b64 = base64.b64encode(other.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        assert other_b64 != public_key
        result = _verify(export, other_b64)
        assert not result.valid
        assert result.reason == "signature does not verify"


def _first_control(export: dict[str, Any]) -> dict[str, Any]:
    return next(iter(export["control_mapping"]["controls"].values()))


def _control_with_missing_field(export: dict[str, Any]) -> dict[str, Any]:
    return next(c for c in export["control_mapping"]["controls"].values() if c["fields_missing"])


class TestRejectedFields:
    @pytest.mark.parametrize("field", list(REJECTED_FIELDS))
    @pytest.mark.parametrize("value", [1.0, 0, None])
    def test_score_or_count_added_to_a_genuine_export_fails(
        self, export: dict[str, Any], public_key: str, field: str, value: Any
    ) -> None:
        # Outside the seal, so the signature alone would not catch it.
        export[field] = value
        result = _verify(export, public_key)
        assert not result.valid
        assert result.reason == (
            f"export carries fields that are not part of the v1 format: {field}"
        )

    def test_all_rejected_fields_are_named(self, export: dict[str, Any], public_key: str) -> None:
        for field in REJECTED_FIELDS:
            export[field] = 0
        reason = _verify(export, public_key).reason
        assert reason is not None
        for field in REJECTED_FIELDS:
            assert field in reason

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
        ("field", "new_value"),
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
        self, export: dict[str, Any], public_key: str, field: str, new_value: Any
    ) -> None:
        assert field in SEALED_FIELDS
        export[field] = new_value
        result = _verify(export, public_key)
        assert not result.valid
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
        assert not _verify(export, public_key).valid

    def test_string_list_order_is_not_significant(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        # The seal sorts lists of strings, so order changes are not tampering.
        export["source_bundle_ids"].reverse()
        _first_control(export)["evidence_fields"].reverse()
        assert _verify(export, public_key).valid

    def test_same_instant_other_offset_still_passes(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["period_start"] = "2026-01-01T02:00:00+02:00"
        assert _verify(export, public_key).valid

    def test_unsealed_field_change_does_not_affect_verdict(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["created_at"] = "2030-01-01T00:00:00Z"
        assert _verify(export, public_key).valid


class TestEnvelopeTampering:
    @pytest.mark.parametrize(
        ("field", "new_value"),
        [
            ("attestation_key_id", "synthetic-test-key-2"),
            ("attested_at", "2026-02-02T09:15:01Z"),
        ],
    )
    def test_editing_an_envelope_field_fails(
        self, export: dict[str, Any], public_key: str, field: str, new_value: str
    ) -> None:
        export[field] = new_value
        result = _verify(export, public_key)
        assert not result.valid
        assert result.reason == "signature does not verify"

    def test_reseal_without_resign_fails(self, export: dict[str, Any], public_key: str) -> None:
        # An attacker who edits content and recomputes the seal still needs the key.
        _first_control(export)["fields_missing"] = []
        export["export_sha256"] = recompute_export_seal(export)
        result = _verify(export, public_key)
        assert not result.valid
        assert result.reason == "signature does not verify"

    def test_moving_attestation_to_another_export_fails(
        self, export: dict[str, Any], public_key: str
    ) -> None:
        export["export_id"] = "00000000-0000-4000-8000-0000000000e2"
        export["export_sha256"] = recompute_export_seal(export)
        assert _verify(export, public_key).reason == "signature does not verify"

    def test_flipped_signature_byte_fails(self, export: dict[str, Any], public_key: str) -> None:
        import base64

        raw = bytearray(base64.b64decode(export["attestation_signature"]))
        raw[0] ^= 0x01
        export["attestation_signature"] = base64.b64encode(bytes(raw)).decode()
        assert _verify(export, public_key).reason == "signature does not verify"


class TestStrictParsing:
    @pytest.mark.parametrize(
        ("field", "value", "reason"),
        [
            ("attested_at", "2026-02-02T09:15:00", "attested_at must include a UTC offset"),
            ("attested_at", "2026-02-02T09:15:00.5Z", "attested_at must be whole seconds"),
            ("attested_at", "yesterday", "attested_at is not an RFC 3339 timestamp"),
            ("period_start", "2026-01-01T00:00:00", "period_start must include a UTC offset"),
            ("attestation_key_id", "", "attestation_key_id missing or empty"),
            (
                "export_id",
                "00000000-0000-4000-8000-0000000000E1",
                "export_id must be a lowercase hyphenated UUID",
            ),
            ("org_id", "not-a-uuid", "org_id is not a UUID"),
            (
                "export_sha256",
                "252E27146C2FE67CA27909B40F6AB2E3EFC8E7E6707D7C226541D9CEE5E457F5",
                "export_sha256 must be 64 lowercase hex characters",
            ),
            ("attestation_signature", "not base64!", "attestation_signature is not valid base64"),
            ("attestation_signature", "AAAA", "attestation_signature must be 64 bytes"),
        ],
    )
    def test_malformed_input_fails_with_reason(
        self, export: dict[str, Any], public_key: str, field: str, value: str, reason: str
    ) -> None:
        export[field] = value
        result = _verify(export, public_key)
        assert not result.valid
        assert result.reason == reason

    def test_unloadable_key_is_a_usage_error(self, export: dict[str, Any]) -> None:
        with pytest.raises(VerificationError):
            _verify(export, "not a key")


class TestSelectPublicKey:
    def test_revoked_key_refused(self) -> None:
        with pytest.raises(ValueError, match="revoked"):
            select_public_key(_load("public-keys.json"), "synthetic-retired-key-0")

    def test_unknown_key_refused(self) -> None:
        with pytest.raises(ValueError, match="no key"):
            select_public_key(_load("public-keys.json"), "nope")

    def test_non_ed25519_key_refused(self) -> None:
        doc = {"keys": [{"public_key_id": "k", "algorithm": "rsa", "public_key": "x"}]}
        with pytest.raises(ValueError, match="Ed25519"):
            select_public_key(doc, "k")

    def test_document_without_keys_refused(self) -> None:
        with pytest.raises(ValueError, match="'keys'"):
            select_public_key({}, "k")


def test_vector_files_are_not_mutated_between_tests(export: dict[str, Any]) -> None:
    pristine = copy.deepcopy(_load("export.json"))
    assert export == pristine
