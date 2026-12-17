"""Governance transparency chain verification.

Verifies append-only hash chain integrity for offline verification.
Each entry is linked by previous_entry_hash forming a tamper-evident chain.

Chain Invariants (INV-ANCHOR-001 through INV-ANCHOR-005):
    - INV-ANCHOR-001: entry_hash[n] = SHA256(canonical({..., previous_entry_hash: entry_hash[n-1]}))
    - INV-ANCHOR-002: DB triggers block UPDATE/DELETE (not verifiable offline)
    - INV-ANCHOR-003: signature_b64 over entry_hash verifiable with public_key_id
    - INV-ANCHOR-004: index strictly incrementing from 0, no gaps
    - INV-ANCHOR-005: Index 0 has previous_entry_hash = "0" * 64

Usage:
    specora-verify verify-log --log transparency-log.json --public-key pubkey.pem

Exit codes:
    0 (PASS): Chain fully valid and every entry signature checked
    1 (WARN): Chain integrity valid, signatures not checked (no key supplied)
    2 (FAIL): Chain integrity violation, or the chain has zero entries
    3 (ERROR): File not found, parse error, cryptography missing, etc.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.errors import VerificationError
from specora_verify.hash import sha256_hex
from specora_verify.jsonload import loads_strict
from specora_verify.verdict import (
    FAILED,
    LIMIT_SIGNATURES_NOT_CHECKED,
    NO_EVIDENCE,
    VERIFIED,
    VERIFIED_LIMITED,
)

# Error codes for chain verification
ERR_CHAIN_PARSE = "CHAIN_PARSE_ERROR"
ERR_CHAIN_SCHEMA = "CHAIN_SCHEMA_ERROR"
ERR_CHAIN_INTEGRITY = "CHAIN_INTEGRITY_ERROR"
ERR_CHAIN_SIGNATURE = "CHAIN_SIGNATURE_ERROR"
ERR_CHAIN_GAP = "CHAIN_GAP_ERROR"
ERR_CHAIN_LINK = "CHAIN_LINK_ERROR"

# Genesis entry marker
GENESIS_PREVIOUS_HASH = "0" * 64

# Chain schema version
CHAIN_SCHEMA_VERSION = 1

# How signature checking went for a chain
SIG_CHECK_DONE = "checked"
SIG_CHECK_NO_KEY = "not_checked_no_key"
SIG_CHECK_SKIPPED = "not_checked_by_request"
SIG_CHECK_LOAD_FAILED = "not_reached"


@dataclass
class ChainEntryVerification:
    """Result of verifying a single chain entry."""

    index: int
    entry_hash: str
    valid: bool
    hash_valid: bool = True
    link_valid: bool = True
    # None means the signature was not checked (no key, or skipped by request).
    signature_valid: bool | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "entry_hash": self.entry_hash,
            "valid": self.valid,
            "hash_valid": self.hash_valid,
            "link_valid": self.link_valid,
            "signature_valid": self.signature_valid,
            "errors": self.errors,
        }


@dataclass
class ChainVerificationResult:
    """Result of full chain verification."""

    valid: bool
    total_entries: int = 0
    verified_count: int = 0
    start_index: int = 0
    end_index: int = -1
    first_entry_hash: str | None = None
    last_entry_hash: str | None = None
    signatures_checked: int = 0
    signature_check: str = SIG_CHECK_NO_KEY
    errors: list[str] = field(default_factory=list)
    entry_results: list[ChainEntryVerification] = field(default_factory=list)

    @property
    def no_evidence(self) -> bool:
        """True when the chain was readable and had zero entries."""
        return self.total_entries == 0 and self.signature_check != SIG_CHECK_LOAD_FAILED

    @property
    def verdict(self) -> str:
        if self.no_evidence:
            return NO_EVIDENCE
        if not self.valid:
            return FAILED
        if self.signature_check != SIG_CHECK_DONE:
            return VERIFIED_LIMITED
        return VERIFIED

    @property
    def limitations(self) -> list[str]:
        if self.verdict == VERIFIED_LIMITED:
            return [LIMIT_SIGNATURES_NOT_CHECKED]
        return []

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "limitations": self.limitations,
            "valid": self.valid,
            "total_entries": self.total_entries,
            "verified_count": self.verified_count,
            "signatures_checked": self.signatures_checked,
            "signature_check": self.signature_check,
            "start_index": self.start_index,
            "end_index": self.end_index,
            "first_entry_hash": self.first_entry_hash,
            "last_entry_hash": self.last_entry_hash,
            "errors": self.errors,
            "entry_results": [e.to_dict() for e in self.entry_results]
            if self.entry_results
            else [],
        }


def _build_canonical_payload(entry: dict[str, Any]) -> dict[str, Any]:
    """Build canonical payload for hash computation.

    This matches the server-side canonical format from:
        Specora Wire Spec v1.0 Annex D (Transparency Chain)

    Args:
        entry: Chain entry dictionary

    Returns:
        Canonical payload dictionary for hashing
    """
    return {
        "schema_version": CHAIN_SCHEMA_VERSION,
        "index": int(entry["index"]),
        "artifact_type": entry["artifact_type"],
        "artifact_sha256": entry["artifact_sha256"],
        "previous_entry_hash": entry["previous_entry_hash"],
        "public_key_id": entry["public_key_id"],
        "created_at": entry["created_at"],
    }


def _compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute entry hash from canonical payload.

    Args:
        entry: Chain entry dictionary

    Returns:
        SHA-256 hex hash of canonical payload
    """
    payload = _build_canonical_payload(entry)
    return sha256_hex(canonical_json_bytes(payload))


def _verify_signature(
    entry_hash: str,
    signature_b64: str,
    public_key: bytes | str,
) -> tuple[bool, str | None]:
    """Verify Ed25519 signature on entry hash.

    Args:
        entry_hash: The entry hash (hex string) to verify
        signature_b64: Base64-encoded Ed25519 signature
        public_key: Public key data (PEM or base64)

    Returns:
        Tuple of (valid, error_message)
    """
    from specora_verify.signature import require_crypto, verify_signature

    # A missing crypto backend must never count as a valid signature.
    require_crypto()

    try:
        result = verify_signature(
            manifest_hash=entry_hash,
            signature_b64=signature_b64,
            public_key=public_key,
        )
        return result.valid, result.errors[0] if result.errors else None

    except Exception as e:
        return False, str(e)


def load_chain_file(path: Path | str) -> list[dict[str, Any]]:
    """Load chain entries from JSON or NDJSON file.

    Supports both formats:
    - JSON array: [{"index": 0, ...}, {"index": 1, ...}]
    - NDJSON: {"index": 0, ...}\n{"index": 1, ...}\n

    Args:
        path: Path to chain file

    Returns:
        List of chain entry dictionaries

    Raises:
        VerificationError: If file cannot be read or parsed
    """
    if isinstance(path, str):
        path = Path(path)

    if not path.exists():
        raise VerificationError(ERR_CHAIN_PARSE, f"Chain file not found: {path}")

    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        raise VerificationError(ERR_CHAIN_PARSE, f"Failed to read chain file: {e}") from e

    # Try JSON array first
    try:
        data = loads_strict(content)
        if isinstance(data, list):
            return data
        raise VerificationError(ERR_CHAIN_SCHEMA, "Chain file must be a JSON array or NDJSON")
    except json.JSONDecodeError:
        pass
    except RecursionError as e:
        raise VerificationError(ERR_CHAIN_PARSE, "Chain file nesting too deep") from e

    # Try NDJSON (newline-delimited JSON)
    entries = []
    for line_num, line in enumerate(content.strip().split("\n"), 1):
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(loads_strict(line))
        except (json.JSONDecodeError, RecursionError) as e:
            raise VerificationError(
                ERR_CHAIN_PARSE,
                f"Failed to parse line {line_num}: {e}",
            ) from e

    return entries


def _str_field(entry: dict[str, Any], name: str) -> str:
    value = entry.get(name, "")
    return value if isinstance(value, str) else ""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_entry_schema(entry: dict[str, Any], index: int) -> list[str]:
    """Validate required fields in chain entry.

    Args:
        entry: Chain entry dictionary
        index: Expected index (for error messages)

    Returns:
        List of validation errors
    """
    errors = []
    required_fields = [
        "index",
        "artifact_type",
        "artifact_sha256",
        "previous_entry_hash",
        "entry_hash",
        "signature_b64",
        "public_key_id",
        "created_at",
    ]

    for field_name in required_fields:
        if field_name not in entry:
            errors.append(f"Entry {index}: missing required field '{field_name}'")

    # Every other field would be outside entry_hash, so its signature would
    # not cover it. Such an entry is refused rather than reported as checked.
    uncovered = sorted(set(entry) - set(required_fields) - {"schema_version"})
    if uncovered:
        errors.append(
            f"Entry {index}: has fields its entry_hash and signature do not cover: "
            + ", ".join(repr(name) for name in uncovered)
        )
    if "schema_version" in entry and entry["schema_version"] != CHAIN_SCHEMA_VERSION:
        errors.append(
            f"Entry {index}: schema_version must be {CHAIN_SCHEMA_VERSION}, "
            f"got {entry['schema_version']!r}"
        )

    # Validate field types
    if "index" in entry and not _is_int(entry["index"]):
        errors.append(f"Entry {index}: index must be an integer")
    for str_field in ("artifact_type", "signature_b64", "public_key_id", "created_at"):
        if str_field in entry and not isinstance(entry[str_field], str):
            errors.append(f"Entry {index}: {str_field} must be a string")

    # Validate hash lengths
    for hash_field in ("entry_hash", "previous_entry_hash", "artifact_sha256"):
        if hash_field in entry:
            value = entry[hash_field]
            if not isinstance(value, str) or len(value) != 64:
                errors.append(f"Entry {index}: {hash_field} must be 64 hex chars")

    # Validate artifact_type
    valid_types = {"attestation", "bundle", "erk", "scorecard"}
    if isinstance(entry.get("artifact_type"), str) and entry["artifact_type"] not in valid_types:
        errors.append(f"Entry {index}: invalid artifact_type '{entry['artifact_type']}'")

    return errors


def verify_chain(
    entries: list[dict[str, Any]],
    public_key: bytes | str | None = None,
    verify_signatures: bool = True,
) -> ChainVerificationResult:
    """Verify chain integrity.

    Checks:
    1. No gaps in index sequence (INV-ANCHOR-004)
    2. Index 0 has previous_entry_hash = GENESIS_PREVIOUS_HASH (INV-ANCHOR-005)
    3. Each entry_hash matches recomputed hash (INV-ANCHOR-001)
    4. Each previous_entry_hash matches prior entry's entry_hash (INV-ANCHOR-001)
    5. All signatures valid (INV-ANCHOR-003)

    Args:
        entries: List of chain entry dictionaries (must be sorted by index)
        public_key: Public key for signature verification (optional)
        verify_signatures: Whether to verify signatures (requires public_key)

    Returns:
        ChainVerificationResult with verification details
    """
    check_signatures = bool(verify_signatures and public_key)
    if not verify_signatures:
        signature_check = SIG_CHECK_SKIPPED
    elif public_key:
        signature_check = SIG_CHECK_DONE
    else:
        signature_check = SIG_CHECK_NO_KEY

    if not entries:
        # Zero entries means nothing was verified; never a pass.
        return ChainVerificationResult(
            valid=False,
            total_entries=0,
            verified_count=0,
            signature_check=signature_check,
            errors=["Chain is empty: there are no entries to verify"],
        )

    # Entries must be objects with an integer index before they can be ordered.
    shape_errors: list[str] = []
    for pos, entry in enumerate(entries):
        if not isinstance(entry, dict):
            shape_errors.append(f"Entry at position {pos}: not a JSON object")
        elif not _is_int(entry.get("index")):
            shape_errors.append(f"Entry at position {pos}: index must be an integer")
    if shape_errors:
        return ChainVerificationResult(
            valid=False,
            total_entries=len(entries),
            signature_check=signature_check,
            errors=shape_errors,
        )

    if check_signatures:
        # Fail closed before any work if the crypto backend is missing.
        from specora_verify.signature import require_crypto

        require_crypto()

    # Sort entries by index to ensure order
    sorted_entries = sorted(entries, key=lambda e: int(e["index"]))

    result = ChainVerificationResult(
        valid=True,
        total_entries=len(sorted_entries),
        signature_check=signature_check,
    )

    entry_results: list[ChainEntryVerification] = []
    previous_entry_hash: str | None = None

    for i, entry in enumerate(sorted_entries):
        entry_index = entry.get("index", i)
        entry_errors: list[str] = []
        hash_valid = True
        link_valid = True
        signature_valid: bool | None = None

        # Validate schema
        schema_errors = _validate_entry_schema(entry, entry_index)
        if schema_errors:
            entry_errors.extend(schema_errors)
            result.valid = False

        # Check index sequence (INV-ANCHOR-004)
        if entry_index != i:
            entry_errors.append(f"Entry {i}: expected index {i}, got {entry_index}")
            result.valid = False

        # Check genesis marker (INV-ANCHOR-005)
        if i == 0:
            if entry.get("previous_entry_hash") != GENESIS_PREVIOUS_HASH:
                entry_errors.append(
                    f"Entry 0: genesis entry must have previous_entry_hash = '{'0' * 64}'"
                )
                link_valid = False
                result.valid = False
        else:
            # Check chain linking (INV-ANCHOR-001)
            if previous_entry_hash and entry.get("previous_entry_hash") != previous_entry_hash:
                entry_errors.append(
                    f"Entry {entry_index}: previous_entry_hash mismatch "
                    f"(expected {str(previous_entry_hash)[:16]}..., "
                    f"got {str(entry.get('previous_entry_hash', ''))[:16]}...)"
                )
                link_valid = False
                result.valid = False

        # Verify entry hash (INV-ANCHOR-001)
        if not schema_errors:
            computed_hash = _compute_entry_hash(entry)
            if computed_hash != entry.get("entry_hash"):
                entry_errors.append(
                    f"Entry {entry_index}: entry_hash mismatch "
                    f"(computed {computed_hash[:16]}..., "
                    f"stored {str(entry.get('entry_hash', ''))[:16]}...)"
                )
                hash_valid = False
                result.valid = False

        # Verify signature (INV-ANCHOR-003)
        if check_signatures and public_key and not schema_errors:
            sig_valid, sig_error = _verify_signature(
                entry_hash=entry.get("entry_hash", ""),
                signature_b64=entry.get("signature_b64", ""),
                public_key=public_key,
            )
            result.signatures_checked += 1
            signature_valid = sig_valid
            if not sig_valid:
                entry_errors.append(
                    f"Entry {entry_index}: signature verification failed: {sig_error}"
                )
                signature_valid = False
                result.valid = False

        # Track entry result
        entry_results.append(
            ChainEntryVerification(
                index=entry_index,
                entry_hash=_str_field(entry, "entry_hash"),
                valid=(
                    hash_valid and link_valid and signature_valid is not False and not schema_errors
                ),
                hash_valid=hash_valid,
                link_valid=link_valid,
                signature_valid=signature_valid,
                errors=entry_errors,
            )
        )

        # Update for next iteration
        previous_entry_hash = _str_field(entry, "entry_hash") or None

    # Populate result
    result.verified_count = len([e for e in entry_results if e.valid])
    result.entry_results = entry_results
    result.start_index = sorted_entries[0].get("index", 0) if sorted_entries else 0
    result.end_index = sorted_entries[-1].get("index", -1) if sorted_entries else -1
    result.first_entry_hash = _str_field(sorted_entries[0], "entry_hash") or None
    result.last_entry_hash = _str_field(sorted_entries[-1], "entry_hash") or None

    # Collect all errors
    for entry_result in entry_results:
        result.errors.extend(entry_result.errors)

    return result


def verify_chain_file(
    path: Path | str,
    public_key_path: Path | str | None = None,
    verify_signatures: bool = True,
    *,
    public_key_data: str | None = None,
) -> ChainVerificationResult:
    """Load and verify chain from file.

    Args:
        path: Path to chain file (JSON array or NDJSON)
        public_key_path: Path to public key file (optional)
        verify_signatures: Whether to verify signatures
        public_key_data: The public key's text, used instead of reading
            ``public_key_path``. A caller that pins the key by fingerprint
            passes the text it computed the fingerprint from, so the key
            checked against the pin is the key used.

    Returns:
        ChainVerificationResult with verification details
    """
    try:
        entries = load_chain_file(path)
    except VerificationError as e:
        return ChainVerificationResult(
            valid=False,
            signature_check=SIG_CHECK_LOAD_FAILED,
            errors=[str(e)],
        )

    # Load public key if provided
    public_key: bytes | str | None = public_key_data
    if public_key_data is None and public_key_path:
        pk_path = Path(public_key_path) if isinstance(public_key_path, str) else public_key_path
        if not pk_path.exists():
            return ChainVerificationResult(
                valid=False,
                signature_check=SIG_CHECK_LOAD_FAILED,
                errors=[f"Public key file not found: {pk_path}"],
            )
        public_key = pk_path.read_text(encoding="utf-8")

    return verify_chain(
        entries=entries,
        public_key=public_key,
        verify_signatures=verify_signatures,
    )
