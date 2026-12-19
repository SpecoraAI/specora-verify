"""Regulatory export attestation verifier.

Apache 2.0. Checks a Specora regulatory compliance export, as returned by
``GET /api/v1/decision-accountability/regulatory-exports/{export_id}``,
against a Specora governance public key. It reaches the same result as the
reference implementation that sealed and signed the golden vector under
``vectors/regulatory-export/``.

The verdict is ``VERIFIED`` only when all of the following hold:

1. The export carries an attestation. An unattested export is ``FAILED``,
   never a pass.
2. The export carries none of the fields in :data:`REJECTED_FIELDS`. The
   format defines no compliance score and no control counts, so an export
   that has one is not a v1 export.
3. The seal (``export_sha256``) recomputes from the sealed fields of the
   export itself: ids, industry, framework and version, reporting period,
   control mapping and source bundle ids. Editing any of them is ``FAILED``.
4. The Ed25519 signature verifies over the canonical attestation envelope,
   which binds the export id, org id, seal, key id and attestation time.
5. When the key comes from a public-keys document (:class:`PublishedKey`),
   the key is not revoked and the attestation time lies inside the key's
   ``not_before`` and ``not_after`` bounds where the document gives them. A
   key the document marks ``retired`` gives ``VERIFIED_LIMITED`` with
   ``key_retired``.

What ``VERIFIED`` does not cover:

* Whether the key is genuinely a Specora key. This module ships no trust
  anchor; the command line pins the key with ``--expect-fingerprint``.
* Fields outside the seal, such as ``created_at`` or ``storage_path``.
* The source evidence bundles themselves. Only their ids are sealed.
* Whether any control is met. ``control_mapping`` records, per mapped
  control, which decision-record fields occur in the exported records
  (``basis: "field_presence"``). ``VERIFIED`` proves that record is the one
  the key holder signed, not that any control works as intended.

Design constraints:

* Stdlib-first. The :mod:`cryptography` library is required only for the
  Ed25519 check, through :func:`specora_verify.signature.load_public_key`,
  which also refuses small-order and malformed keys.
* No network calls. The caller supplies the public key.
* Strict parsing. Inputs the reference implementation never produces
  (timestamps without an offset or not in RFC 3339 form, uppercase hex,
  non-canonical UUIDs, fractional seconds on the attestation time) are
  rejected instead of normalized, so this verifier is never more permissive
  than the format it checks.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.errors import VerificationError
from specora_verify.key_source import raw_ed25519_public_key
from specora_verify.verdict import FAILED, LIMIT_KEY_RETIRED, VERIFIED, VERIFIED_LIMITED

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
"""Top-level fields a v1 export never carries. Any of them, even null, is FAILED.

They sit outside the seal, so without this check they could be added to a
genuine export, or appear in an export from an incompatible producer, and
still look signed.
"""

KEY_STATUS_ACTIVE = "active"
KEY_STATUS_RETIRED = "retired"
KEY_STATUS_REVOKED = "revoked"
KEY_STATUSES: tuple[str, ...] = (KEY_STATUS_ACTIVE, KEY_STATUS_RETIRED, KEY_STATUS_REVOKED)
"""Key statuses a public-keys document may state. Any other value is refused."""

KEY_LOAD_ERROR = "KEY_LOAD_ERROR"

_PERIOD_FIELDS = ("period_start", "period_end")
_HEX = frozenset("0123456789abcdef")
# RFC 3339 date-time with seconds and an explicit offset; at most six
# fractional digits, which is all a timestamp here can carry.
_RFC3339 = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_NO_OFFSET = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?$")


@dataclass(frozen=True)
class PublishedKey:
    """One key from a saved public-keys response, checked by :func:`select_public_key`."""

    public_key_id: str
    public_key: str
    status: str
    not_before: datetime | None = None
    not_after: datetime | None = None


@dataclass
class RegulatoryExportVerificationResult:
    """Outcome of :func:`verify_regulatory_export` or :func:`check_export_contents`.

    ``verdict`` is ``VERIFIED``, ``VERIFIED_LIMITED`` (with ``limitations``
    naming why) or ``FAILED`` (with ``reason``). ``valid`` is true for the
    first two. ``key_status`` is the status the public-keys document states
    for the signing key, or None when the key was supplied directly.
    """

    valid: bool
    verdict: str
    limitations: list[str] = field(default_factory=list)
    reason: str | None = None
    export_id: str | None = None
    org_id: str | None = None
    export_sha256: str | None = None
    key_id: str | None = None
    signed_at: str | None = None
    key_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "verdict": self.verdict,
            "limitations": list(self.limitations),
            "reason": self.reason,
            "export_id": self.export_id,
            "org_id": self.org_id,
            "export_sha256": self.export_sha256,
            "key_id": self.key_id,
            "signed_at": self.signed_at,
            "key_status": self.key_status,
        }


def _failed(reason: str, **fields: Any) -> RegulatoryExportVerificationResult:
    return RegulatoryExportVerificationResult(valid=False, verdict=FAILED, reason=reason, **fields)


def recompute_export_seal(export: dict[str, Any]) -> str:
    """Recompute ``export_sha256`` from the sealed fields of ``export``.

    Mirrors the reference seal: fields that are null are left out, lists made
    only of strings are sorted (recursively), and the reporting-period bounds
    are rendered in UTC with six fractional digits. The result is the SHA-256
    of the canonical JSON (Wire Spec v1.0 section 4).

    Raises:
        ValueError: if a period bound is not an RFC 3339 timestamp with an
            explicit offset.
    """
    payload: dict[str, Any] = {}
    for name in SEALED_FIELDS:
        value = export.get(name)
        if value is None:
            continue
        if name in _PERIOD_FIELDS:
            payload[name] = _parse_rfc3339(value, name).isoformat(timespec="microseconds")
        else:
            payload[name] = _normalize(value)
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def build_attestation_envelope(export: dict[str, Any]) -> dict[str, str]:
    """Rebuild the signed envelope from the export's own fields.

    Raises:
        ValueError: if a field the envelope needs is missing or malformed.
    """
    attested_at = export.get("attested_at")
    signed_at = _parse_rfc3339(attested_at, "attested_at")
    if isinstance(attested_at, str) and "." in attested_at:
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


def check_export_contents(export: Any) -> RegulatoryExportVerificationResult | None:
    """Run every check that needs no key.

    Returns a ``FAILED`` result for the first check that does not pass, or
    None when the export is attested, carries no rejected field, is well
    formed, and its content matches its seal. None is not a pass: the
    signature has not been checked yet.
    """
    if not isinstance(export, dict):
        return _failed("export must be a JSON object")

    signature_b64 = export.get("attestation_signature")
    if not isinstance(signature_b64, str) or not signature_b64:
        return _failed("export is not attested")

    unexpected = [name for name in REJECTED_FIELDS if name in export]
    if unexpected:
        return _failed(
            "export carries fields that are not part of the v1 format: " + ", ".join(unexpected)
        )

    try:
        envelope = build_attestation_envelope(export)
        recomputed = recompute_export_seal(export)
    except ValueError as exc:
        return _failed(str(exc))

    if recomputed != envelope["export_sha256"]:
        return _failed("export content does not match its seal", **_envelope_fields(envelope))
    return None


def select_public_key(keys_document: Any, key_id: str) -> PublishedKey:
    """Pick and check the key for ``key_id`` in a saved public-keys response.

    ``keys_document`` is the JSON returned by
    ``GET /api/v1/authority/public-keys``. The document must hold a ``keys``
    list of objects whose ``public_key_id`` values are distinct strings. The
    entry for ``key_id`` must state ``algorithm`` ``ed25519``, a non-empty
    ``public_key``, a ``status`` from :data:`KEY_STATUSES`, and
    ``not_before`` and ``not_after`` that are null, absent or RFC 3339
    timestamps with an offset. A revoked key is returned, not refused here:
    :func:`verify_regulatory_export` reports it as ``FAILED``.

    Raises:
        ValueError: if the document is malformed, names ``key_id`` more than
            once, or has no entry for it.
    """
    keys = keys_document.get("keys") if isinstance(keys_document, dict) else None
    if not isinstance(keys, list):
        raise ValueError("the public-keys document has no 'keys' list")
    seen: set[str] = set()
    found: dict[str, Any] | None = None
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            raise ValueError(f"entry {index} of the public-keys document is not an object")
        entry_id = entry.get("public_key_id")
        if not isinstance(entry_id, str) or not entry_id:
            raise ValueError(f"entry {index} of the public-keys document has no public_key_id")
        if entry_id in seen:
            raise ValueError(f"the public-keys document lists key {entry_id!r} more than once")
        seen.add(entry_id)
        if entry_id == key_id:
            found = entry
    if found is None:
        raise ValueError(f"the public-keys document has no key with public_key_id {key_id!r}")

    if found.get("algorithm") != ATTESTATION_ALGORITHM:
        raise ValueError(f"key {key_id!r} is not stated to be an Ed25519 key")
    public_key = found.get("public_key")
    if not isinstance(public_key, str) or not public_key.strip():
        raise ValueError(f"key {key_id!r} has no public_key")
    status = found.get("status")
    if not isinstance(status, str) or status not in KEY_STATUSES:
        raise ValueError(
            f"key {key_id!r} has status {status!r}; expected one of {', '.join(KEY_STATUSES)}"
        )
    bounds: dict[str, datetime | None] = {}
    for name in ("not_before", "not_after"):
        value = found.get(name)
        bounds[name] = None if value is None else _parse_rfc3339(value, f"key {key_id!r} {name}")
    return PublishedKey(
        public_key_id=key_id,
        public_key=public_key.strip(),
        status=status,
        not_before=bounds["not_before"],
        not_after=bounds["not_after"],
    )


def verify_regulatory_export(
    export: Any,
    *,
    public_key: str | bytes | PublishedKey,
) -> RegulatoryExportVerificationResult:
    """Verify a regulatory export's seal and attestation.

    Args:
        export: The parsed GET response for one regulatory export.
        public_key: The Specora governance public key: PEM, base64 of the raw
            32 bytes, 64 hex characters, raw bytes, or a :class:`PublishedKey`
            from :func:`select_public_key`. Supply it out of band.

    Returns:
        :class:`RegulatoryExportVerificationResult`. The verdict is
        ``VERIFIED`` only if every check in the module docstring passes.

    Raises:
        ValueError: if a :class:`PublishedKey` is given for another key id
            than the one the export names.
        specora_verify.errors.CryptoUnavailableError: if the optional
            ``cryptography`` package is not installed.
        specora_verify.errors.VerificationError: if ``public_key`` cannot be
            loaded or is a small-order or malformed key (no verdict on the
            export).
    """
    failed = check_export_contents(export)
    if failed is not None:
        return failed
    envelope = build_attestation_envelope(export)
    fields = _envelope_fields(envelope)
    signed_at = _parse_rfc3339(export["attested_at"], "attested_at")

    key_status: str | None = None
    key_data: str | bytes
    if isinstance(public_key, PublishedKey):
        if public_key.public_key_id != envelope["key_id"]:
            raise ValueError(
                f"the key given is {public_key.public_key_id!r}, but the export was "
                f"attested with {envelope['key_id']!r}"
            )
        key_status = public_key.status
        fields["key_status"] = key_status
        if key_status == KEY_STATUS_REVOKED:
            return _failed(
                f"the signing key {public_key.public_key_id!r} is revoked in the "
                "public-keys document",
                **fields,
            )
        if public_key.not_before is not None and signed_at < public_key.not_before:
            return _failed(
                f"the export was attested at {envelope['signed_at']}, before the signing "
                "key's not_before",
                **fields,
            )
        if public_key.not_after is not None and signed_at > public_key.not_after:
            return _failed(
                f"the export was attested at {envelope['signed_at']}, after the signing "
                "key's not_after",
                **fields,
            )
        key_data = public_key.public_key
    else:
        key_data = public_key

    raw_key = raw_ed25519_public_key(key_data)
    if raw_key is None:
        raise VerificationError(
            KEY_LOAD_ERROR,
            "the public key is not an Ed25519 key in PEM, base64 (32 bytes) or hex form",
        )

    try:
        signature = base64.b64decode(export["attestation_signature"], validate=True)
    except (binascii.Error, ValueError):
        return _failed("attestation_signature is not valid base64", **fields)
    if len(signature) != 64:
        return _failed("attestation_signature must be 64 bytes", **fields)

    from specora_verify.signature import load_public_key

    # Raises CryptoUnavailableError without the crypto extra, and
    # VerificationError for a small-order or malformed key.
    key = load_public_key(raw_key, "raw")
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(signature, canonical_json_bytes(envelope))
    except InvalidSignature:
        return _failed("signature does not verify", **fields)

    if key_status == KEY_STATUS_RETIRED:
        return RegulatoryExportVerificationResult(
            valid=True, verdict=VERIFIED_LIMITED, limitations=[LIMIT_KEY_RETIRED], **fields
        )
    return RegulatoryExportVerificationResult(valid=True, verdict=VERIFIED, **fields)


def _envelope_fields(envelope: dict[str, str]) -> dict[str, Any]:
    return {
        "export_id": envelope["export_id"],
        "org_id": envelope["org_id"],
        "export_sha256": envelope["export_sha256"],
        "key_id": envelope["key_id"],
        "signed_at": envelope["signed_at"],
    }


def _normalize(value: Any) -> Any:
    if isinstance(value, list):
        items = [_normalize(item) for item in value]
        if all(isinstance(item, str) for item in items):
            return sorted(items)
        return items
    if isinstance(value, dict):
        return {key: _normalize(item) for key, item in value.items()}
    return value


def _parse_rfc3339(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{name} missing or not a string")
    match = _RFC3339.fullmatch(value)
    if match is None:
        # Name the most common mistake: a timestamp with no offset names no
        # instant, so the same export would verify in one timezone and fail
        # in another.
        if _NO_OFFSET.fullmatch(value):
            raise ValueError(f"{name} must include a UTC offset")
        raise ValueError(f"{name} is not an RFC 3339 timestamp")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{name} is not an RFC 3339 timestamp") from exc
    return parsed.astimezone(UTC)


def _canonical_uuid(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} missing or not a string")
    try:
        canonical = str(uuid.UUID(value))
    except ValueError as exc:
        raise ValueError(f"{name} is not a UUID") from exc
    if canonical != value:
        raise ValueError(f"{name} must be a lowercase hyphenated UUID")
    return value


def _seal_hex(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in _HEX for c in value):
        raise ValueError("export_sha256 must be 64 lowercase hex characters")
    return value
