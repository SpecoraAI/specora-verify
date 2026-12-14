"""Regulatory export attestation verifier.

Apache 2.0. Checks a Specora regulatory compliance export, as returned by
``GET /api/v1/decision-accountability/regulatory-exports/{export_id}``,
against a Specora governance public key. Produces the same verdict as the
platform reference implementation on the golden vectors under
``vectors/regulatory-export/``.

A PASS means all of the following hold:

1. The export carries an attestation (an unattested export is a FAIL,
   never a PASS).
2. The export carries none of the fields in :data:`REJECTED_FIELDS`. The
   format defines no compliance score or control counts, so an export that
   has one is not a v1 export.
3. The seal (``export_sha256``) recomputes from the sealed fields of the
   export itself: ids, industry, framework and version, compliance period,
   control mapping and source bundle ids. Editing any of them makes the
   export FAIL.
4. The Ed25519 signature verifies over the canonical attestation envelope,
   which binds the export id, org id, seal, key id and attestation time.

What a PASS does not cover:

* Whether the key you supplied is genuinely a Specora key. Pin it out of
  band.
* Fields outside the seal, such as ``created_at`` or ``storage_path``.
* Whether any control is met. ``control_mapping`` records, per mapped
  control, which decision-record fields occur in the exported records
  (``basis: "field_presence"``). A PASS proves that record is the one
  Specora signed, not that a control operates effectively.

Design constraints:

* Stdlib-first. The :mod:`cryptography` library is required only for the
  Ed25519 check, through :func:`specora_verify.signature.load_public_key`.
* No network calls. The caller supplies the public key.
* Strict parsing. Inputs the platform never produces (naive timestamps,
  uppercase hex, fractional seconds on the attestation time) are rejected
  instead of normalized, so this verifier is never more permissive than the
  format it checks.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from specora_verify.canonical import canonical_json_bytes

ATTESTATION_SCHEMA = "specora.regulatory-export-attestation/v1"
"""Wire identifier of the signed envelope."""

ATTESTATION_ALGORITHM = "ed25519"

SEALED_FIELDS: tuple[str, ...] = (
    "export_id",
    "org_id",
    "industry",
    "framework",
    "framework_version",
    "period_start",
    "period_end",
    "control_mapping",
    "source_bundle_ids",
)
"""Export fields covered by ``export_sha256``."""

REJECTED_FIELDS: tuple[str, ...] = (
    "compliance_score",
    "controls_satisfied",
    "controls_partial",
    "controls_gaps",
)
"""Top-level fields a v1 export never carries. Any of them, even null, is a FAIL.

They sit outside the seal, so without this check they could be added to a
genuine export, or appear in an export from an incompatible producer, and
still look signed.
"""

_PERIOD_FIELDS = ("period_start", "period_end")
_HEX = frozenset("0123456789abcdef")


@dataclass
class RegulatoryExportVerificationResult:
    """Outcome of :func:`verify_regulatory_export`."""

    valid: bool
    reason: str | None = None
    export_id: str | None = None
    org_id: str | None = None
    export_sha256: str | None = None
    key_id: str | None = None
    signed_at: str | None = None


def recompute_export_seal(export: dict[str, Any]) -> str:
    """Recompute ``export_sha256`` from the sealed fields of ``export``.

    Mirrors the platform seal: fields that are null are left out, lists made
    only of strings are sorted (recursively), and the compliance-period bounds
    are rendered in UTC with six fractional digits. The result is the SHA-256
    of the canonical JSON (Wire Spec v1.0 section 4).

    Raises:
        ValueError: if a period bound is not an RFC 3339 timestamp with an
            explicit offset.
    """
    payload: dict[str, Any] = {}
    for field in SEALED_FIELDS:
        value = export.get(field)
        if value is None:
            continue
        if field in _PERIOD_FIELDS:
            payload[field] = _parse_rfc3339(value, field).isoformat(timespec="microseconds")
        else:
            payload[field] = _normalize(value)
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def build_attestation_envelope(export: dict[str, Any]) -> dict[str, str]:
    """Rebuild the signed envelope from the export's own fields.

    Raises:
        ValueError: if a field the envelope needs is missing or malformed.
    """
    signed_at = _parse_rfc3339(export.get("attested_at"), "attested_at")
    if signed_at.microsecond:
        raise ValueError("attested_at must be whole seconds")

    key_id = export.get("attestation_key_id")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("attestation_key_id missing or empty")

    return {
        "schema": ATTESTATION_SCHEMA,
        "export_id": _canonical_uuid(export.get("export_id"), "export_id"),
        "org_id": _canonical_uuid(export.get("org_id"), "org_id"),
        "export_sha256": _seal_hex(export.get("export_sha256")),
        "key_id": key_id,
        "algorithm": ATTESTATION_ALGORITHM,
        "signed_at": signed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def attestation_signing_bytes(export: dict[str, Any]) -> bytes:
    """Canonical bytes the attestation signature covers."""
    return canonical_json_bytes(build_attestation_envelope(export))


def select_public_key(keys_document: dict[str, Any], key_id: str) -> str:
    """Pick the key for ``key_id`` from a saved public-keys response.

    ``keys_document`` is the JSON returned by
    ``GET /api/v1/authority/public-keys``. Revoked keys are refused.

    Raises:
        ValueError: if no usable key matches ``key_id``.
    """
    keys = keys_document.get("keys") if isinstance(keys_document, dict) else None
    if not isinstance(keys, list):
        raise ValueError("public-keys document has no 'keys' list")
    for entry in keys:
        if isinstance(entry, dict) and entry.get("public_key_id") == key_id:
            if entry.get("status") == "revoked":
                raise ValueError(f"key {key_id!r} is revoked")
            if entry.get("algorithm", ATTESTATION_ALGORITHM) != ATTESTATION_ALGORITHM:
                raise ValueError(f"key {key_id!r} is not an Ed25519 key")
            public_key = entry.get("public_key")
            if not isinstance(public_key, str) or not public_key:
                raise ValueError(f"key {key_id!r} has no public_key")
            return public_key
    raise ValueError(f"no key with public_key_id {key_id!r} in the public-keys document")


def verify_regulatory_export(
    export: dict[str, Any],
    *,
    public_key: str | bytes,
) -> RegulatoryExportVerificationResult:
    """Verify a regulatory export's seal and attestation.

    Args:
        export: The parsed GET response for one regulatory export.
        public_key: The Specora governance public key, as PEM, base64 of the
            raw 32 bytes, or raw bytes. Supply it out of band.

    Returns:
        :class:`RegulatoryExportVerificationResult`; ``valid`` is true only if
        every check in the module docstring passes.

    Raises:
        specora_verify.errors.VerificationError: if ``public_key`` cannot be
            loaded (a usage error, not a verdict on the export).
    """
    from specora_verify.signature import load_public_key

    if not isinstance(export, dict):
        return RegulatoryExportVerificationResult(
            valid=False, reason="export must be a JSON object"
        )

    signature_b64 = export.get("attestation_signature")
    if not isinstance(signature_b64, str) or not signature_b64:
        return RegulatoryExportVerificationResult(valid=False, reason="export is not attested")

    unexpected = [field for field in REJECTED_FIELDS if field in export]
    if unexpected:
        return RegulatoryExportVerificationResult(
            valid=False,
            reason=(
                "export carries fields that are not part of the v1 format: " + ", ".join(unexpected)
            ),
        )

    try:
        envelope = build_attestation_envelope(export)
        recomputed = recompute_export_seal(export)
    except ValueError as exc:
        return RegulatoryExportVerificationResult(valid=False, reason=str(exc))

    fields = {
        "export_id": envelope["export_id"],
        "org_id": envelope["org_id"],
        "export_sha256": envelope["export_sha256"],
        "key_id": envelope["key_id"],
        "signed_at": envelope["signed_at"],
    }

    if recomputed != envelope["export_sha256"]:
        return RegulatoryExportVerificationResult(
            valid=False, reason="export content does not match its seal", **fields
        )

    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return RegulatoryExportVerificationResult(
            valid=False, reason="attestation_signature is not valid base64", **fields
        )
    if len(signature) != 64:
        return RegulatoryExportVerificationResult(
            valid=False, reason="attestation_signature must be 64 bytes", **fields
        )

    key = load_public_key(public_key, "auto")
    try:
        key.verify(signature, canonical_json_bytes(envelope))
    except Exception:
        return RegulatoryExportVerificationResult(
            valid=False, reason="signature does not verify", **fields
        )

    return RegulatoryExportVerificationResult(valid=True, **fields)


def _normalize(value: Any) -> Any:
    if isinstance(value, list):
        items = [_normalize(item) for item in value]
        if all(isinstance(item, str) for item in items):
            return sorted(items)
        return items
    if isinstance(value, dict):
        return {key: _normalize(item) for key, item in value.items()}
    return value


def _parse_rfc3339(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} missing or not a string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field} is not an RFC 3339 timestamp") from exc
    # A naive timestamp names no instant: the same export would verify in one
    # timezone and fail in another. Reject it.
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a UTC offset")
    return parsed.astimezone(UTC)


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} missing or not a string")
    try:
        canonical = str(uuid.UUID(value))
    except ValueError as exc:
        raise ValueError(f"{field} is not a UUID") from exc
    if canonical != value:
        raise ValueError(f"{field} must be a lowercase hyphenated UUID")
    return value


def _seal_hex(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in _HEX for c in value):
        raise ValueError("export_sha256 must be 64 lowercase hex characters")
    return value
