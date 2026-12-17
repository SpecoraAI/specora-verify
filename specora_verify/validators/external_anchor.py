"""External anchor verification.

Verifies external transparency anchors published to immutable external surfaces
(GitHub Releases, S3 versioned buckets).

External anchors form a "chain of chains" where each anchor:
- References the transparency chain head (index, hash, signature)
- Links to the previous external anchor via hash-chain
- Is signed with Ed25519 for tamper detection

Invariants (INV-ANCHOR-006 through INV-ANCHOR-008):
    - INV-ANCHOR-006: External anchor hash chaining (previous_external_anchor_hash)
    - INV-ANCHOR-007: External anchor signature binding (verifiable with key registry)
    - INV-ANCHOR-008: Publication immutability (release tags immutable)

Usage:
    specora-verify verify-external-anchor anchor.json --public-key pubkey.pem
    specora-verify verify-external-anchor-chain anchors/ --public-key pubkey.pem

Exit codes:
    0 (PASS): Anchor fully valid
    2 (FAIL): Anchor integrity violation
    3 (ERROR): File not found, parse error, etc.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.errors import CryptoUnavailableError
from specora_verify.hash import sha256_hex
from specora_verify.jsonload import loads_strict

# Error codes for external anchor verification
ERR_ANCHOR_PARSE = "EXTERNAL_ANCHOR_PARSE_ERROR"
ERR_ANCHOR_SCHEMA = "EXTERNAL_ANCHOR_SCHEMA_ERROR"
ERR_ANCHOR_HASH = "EXTERNAL_ANCHOR_HASH_ERROR"
ERR_ANCHOR_SIGNATURE = "EXTERNAL_ANCHOR_SIGNATURE_ERROR"
ERR_ANCHOR_CHAIN = "EXTERNAL_ANCHOR_CHAIN_ERROR"

# Genesis marker for first external anchor
EXTERNAL_ANCHOR_GENESIS_HASH = "0" * 64

# External anchor schema version
EXTERNAL_ANCHOR_SCHEMA_VERSION = 1

# Required fields in external anchor
EXTERNAL_ANCHOR_REQUIRED_FIELDS = [
    "schema_version",
    "timestamp",
    "chain_head_index",
    "chain_head_hash",
    "chain_head_signature",
    "chain_head_key_id",
    "previous_external_anchor_hash",
    "anchor_hash",
    "anchor_signature",
    "anchor_key_id",
]

# anchor_key_id names the signing key, but neither anchor_hash nor the anchor
# signature covers it, so anyone can change it without breaking either. It is
# the one required field outside the hash. It is compared only with a value the
# caller gives (--expect-anchor-key-id), and even a match is a label check.
ANCHOR_KEY_ID_NOTE = (
    "anchor_key_id is a label that neither anchor_hash nor the signature covers; "
    "it is NOT authenticated, and is only compared with --expect-anchor-key-id"
)

# chain_head_signature and chain_head_key_id are inside anchor_hash, so the
# anchor signature covers them, but no command checks chain_head_signature
# against a key: the format does not say where that key comes from.
CHAIN_HEAD_NOTE = (
    "chain_head_signature and chain_head_key_id are carried and covered by anchor_hash, "
    "but are NOT checked: no key for the chain head signature is defined"
)


@dataclass
class ExternalAnchorVerificationResult:
    """Result of verifying a single external anchor."""

    valid: bool
    chain_head_index: int = 0
    anchor_hash: str = ""
    previous_anchor_hash: str = ""
    hash_valid: bool = True
    # False only when a signature check ran and failed; see signature_checked.
    signature_valid: bool = True
    # True only when the anchor signature was actually verified.
    signature_checked: bool = False
    schema_valid: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # The anchor's anchor_key_id as stated; a label, never authenticated.
    anchor_key_id: str = ""
    # True only when it was compared with an expected value and matched.
    anchor_key_id_matched: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "anchor_key_id": self.anchor_key_id,
            "anchor_key_id_authenticated": False,
            "anchor_key_id_matched": self.anchor_key_id_matched,
            "chain_head_signature_checked": False,
            "chain_head_index": self.chain_head_index,
            "anchor_hash": self.anchor_hash,
            "previous_anchor_hash": self.previous_anchor_hash,
            "hash_valid": self.hash_valid,
            "signature_valid": self.signature_valid,
            "signature_checked": self.signature_checked,
            "schema_valid": self.schema_valid,
            "errors": self.errors,
            "warnings": self.warnings,
        }


@dataclass
class ExternalAnchorChainResult:
    """Result of verifying external anchor chain."""

    valid: bool
    total_anchors: int = 0
    verified_count: int = 0
    first_anchor_hash: str | None = None
    last_anchor_hash: str | None = None
    first_chain_index: int | None = None
    last_chain_index: int | None = None
    errors: list[str] = field(default_factory=list)
    anchor_results: list[ExternalAnchorVerificationResult] = field(default_factory=list)

    @property
    def signatures_checked(self) -> int:
        return sum(1 for r in self.anchor_results if r.signature_checked)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "total_anchors": self.total_anchors,
            "verified_count": self.verified_count,
            "signatures_checked": self.signatures_checked,
            "first_anchor_hash": self.first_anchor_hash,
            "last_anchor_hash": self.last_anchor_hash,
            "first_chain_index": self.first_chain_index,
            "last_chain_index": self.last_chain_index,
            "errors": self.errors,
            "anchor_results": [r.to_dict() for r in self.anchor_results],
        }


def _build_anchor_payload_for_hash(anchor: dict[str, Any]) -> dict[str, Any]:
    """Build the canonical payload for computing anchor_hash.

    The anchor_hash is computed over these fields (excluding signatures):
    {
        "schema_version": 1,
        "timestamp": "...",
        "chain_head_index": 0,
        "chain_head_hash": "...",
        "chain_head_signature": "...",
        "chain_head_key_id": "...",
        "previous_external_anchor_hash": "..."
    }
    """
    return {
        "schema_version": anchor.get("schema_version", EXTERNAL_ANCHOR_SCHEMA_VERSION),
        "timestamp": anchor["timestamp"],
        "chain_head_index": anchor["chain_head_index"],
        "chain_head_hash": anchor["chain_head_hash"],
        "chain_head_signature": anchor["chain_head_signature"],
        "chain_head_key_id": anchor["chain_head_key_id"],
        "previous_external_anchor_hash": anchor["previous_external_anchor_hash"],
    }


def validate_external_anchor_schema(anchor: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate external anchor schema has all required fields."""
    errors = []

    for field_name in EXTERNAL_ANCHOR_REQUIRED_FIELDS:
        if field_name not in anchor:
            errors.append(f"Missing required field: {field_name}")

    # Every other field would be outside anchor_hash, so the anchor signature
    # would not cover it. Such an anchor is refused rather than reported as checked.
    # anchor_key_id is the one required field outside the hash; see ANCHOR_KEY_ID_NOTE.
    uncovered = sorted(set(anchor) - set(EXTERNAL_ANCHOR_REQUIRED_FIELDS))
    if uncovered:
        errors.append(
            "Has fields its anchor_hash and signature do not cover: "
            + ", ".join(repr(name) for name in uncovered)
        )

    # Validate schema version
    if anchor.get("schema_version") != EXTERNAL_ANCHOR_SCHEMA_VERSION:
        errors.append(
            f"Unsupported schema_version: {anchor.get('schema_version')} "
            f"(expected {EXTERNAL_ANCHOR_SCHEMA_VERSION})"
        )

    # Validate hash lengths
    for hash_field in ["chain_head_hash", "previous_external_anchor_hash", "anchor_hash"]:
        if hash_field in anchor:
            value = anchor[hash_field]
            if len(value) != 64 or not all(c in "0123456789abcdef" for c in value):
                errors.append(f"Invalid hash format for {hash_field}: expected 64 hex chars")

    return len(errors) == 0, errors


def verify_external_anchor(
    anchor: dict[str, Any],
    public_key_bytes: bytes | None = None,
    *,
    verify_signature: bool = True,
    expected_anchor_key_id: str | None = None,
) -> ExternalAnchorVerificationResult:
    """Verify a single external anchor.

    Args:
        anchor: External anchor dictionary
        public_key_bytes: Ed25519 public key bytes (32 bytes) for signature verification
        verify_signature: Whether to verify the signature (requires cryptography)
        expected_anchor_key_id: When given, the anchor fails unless its
            anchor_key_id is exactly this value (see ANCHOR_KEY_ID_NOTE)

    Returns:
        ExternalAnchorVerificationResult with verification status
    """
    errors: list[str] = []
    warnings: list[str] = []
    hash_valid = True
    signature_valid = True
    schema_valid = True

    # Validate schema
    schema_valid, schema_errors = validate_external_anchor_schema(anchor)
    if not schema_valid:
        errors.extend(schema_errors)
        return ExternalAnchorVerificationResult(
            valid=False,
            chain_head_index=anchor.get("chain_head_index", 0),
            anchor_hash=anchor.get("anchor_hash", ""),
            previous_anchor_hash=anchor.get("previous_external_anchor_hash", ""),
            hash_valid=False,
            signature_valid=False,
            schema_valid=False,
            errors=errors,
        )

    # Verify anchor_hash
    payload_for_hash = _build_anchor_payload_for_hash(anchor)
    computed_hash = sha256_hex(canonical_json_bytes(payload_for_hash))

    if computed_hash != anchor["anchor_hash"]:
        hash_valid = False
        errors.append(
            f"Anchor hash mismatch: computed {computed_hash[:16]}..., "
            f"stored {anchor['anchor_hash'][:16]}..."
        )

    # Verify signature if requested and key provided
    signature_checked = False
    if verify_signature and public_key_bytes is not None:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:
            # Never skip: a missing backend means no verdict, not a pass.
            raise CryptoUnavailableError("Anchor signature verification") from exc
        try:
            from specora_verify.weak_keys import weak_ed25519_key_reason

            weak = weak_ed25519_key_reason(public_key_bytes)
            if weak is not None:
                raise ValueError(weak)
            public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            signature_bytes = base64.b64decode(anchor["anchor_signature"])

            try:
                public_key.verify(signature_bytes, anchor["anchor_hash"].encode("utf-8"))
                signature_checked = True
            except InvalidSignature:
                signature_valid = False
                errors.append("Anchor signature verification failed")

        except Exception as e:
            signature_valid = False
            errors.append(f"Signature verification error: {e}")

    elif verify_signature and public_key_bytes is None:
        warnings.append("Signature verification skipped: no public key provided")

    stated_key_id = anchor["anchor_key_id"]
    key_id_ok = True
    if expected_anchor_key_id is not None:
        key_id_ok = stated_key_id == expected_anchor_key_id
        if not key_id_ok:
            errors.append(
                f"anchor_key_id {stated_key_id!r} is not the expected "
                f"{expected_anchor_key_id!r} (--expect-anchor-key-id)"
            )

    return ExternalAnchorVerificationResult(
        valid=hash_valid and signature_valid and key_id_ok,
        anchor_key_id=stated_key_id if isinstance(stated_key_id, str) else repr(stated_key_id),
        anchor_key_id_matched=expected_anchor_key_id is not None and key_id_ok,
        chain_head_index=anchor.get("chain_head_index", 0),
        anchor_hash=anchor.get("anchor_hash", ""),
        previous_anchor_hash=anchor.get("previous_external_anchor_hash", ""),
        hash_valid=hash_valid,
        signature_valid=signature_valid if verify_signature else True,
        signature_checked=signature_checked,
        schema_valid=schema_valid,
        errors=errors,
        warnings=warnings,
    )


def verify_external_anchor_chain(
    anchors: list[dict[str, Any]],
    public_key_bytes: bytes | None = None,
    *,
    verify_signatures: bool = True,
    expected_anchor_key_id: str | None = None,
) -> ExternalAnchorChainResult:
    """Verify external anchor chain integrity.

    Checks:
    1. Each anchor's previous_external_anchor_hash matches prior anchor_hash
    2. First anchor has GENESIS hash as previous
    3. Each anchor's anchor_hash is correctly computed
    4. Signatures are valid (if public key provided)

    Args:
        anchors: List of external anchor dictionaries, in order
        public_key_bytes: Ed25519 public key bytes for signature verification
        verify_signatures: Whether to verify signatures

    Returns:
        ExternalAnchorChainResult with verification status
    """
    errors: list[str] = []
    anchor_results: list[ExternalAnchorVerificationResult] = []

    if not anchors:
        # Zero anchors means nothing was verified; never a pass.
        return ExternalAnchorChainResult(
            valid=False,
            total_anchors=0,
            verified_count=0,
            errors=["No anchors to verify"],
        )

    # Sort anchors by chain_head_index
    sorted_anchors = sorted(anchors, key=lambda a: a.get("chain_head_index", 0))

    expected_previous_hash = EXTERNAL_ANCHOR_GENESIS_HASH

    for i, anchor in enumerate(sorted_anchors):
        # Verify individual anchor
        result = verify_external_anchor(
            anchor,
            public_key_bytes=public_key_bytes,
            verify_signature=verify_signatures,
            expected_anchor_key_id=expected_anchor_key_id,
        )
        anchor_results.append(result)

        if not result.valid:
            errors.extend(result.errors)

        # Check chain linkage
        actual_previous = anchor.get("previous_external_anchor_hash", "")
        if actual_previous != expected_previous_hash:
            errors.append(
                f"Chain break at anchor {i} "
                f"(chain_head_index={anchor.get('chain_head_index', '?')}): "
                f"previous_hash ({actual_previous[:16]}...) does not match "
                f"expected ({expected_previous_hash[:16]}...)"
            )

        # Update expected for next iteration
        expected_previous_hash = anchor.get("anchor_hash", "")

    valid = len(errors) == 0
    verified_count = sum(1 for r in anchor_results if r.valid)

    return ExternalAnchorChainResult(
        valid=valid,
        total_anchors=len(anchors),
        verified_count=verified_count,
        first_anchor_hash=sorted_anchors[0].get("anchor_hash") if sorted_anchors else None,
        last_anchor_hash=sorted_anchors[-1].get("anchor_hash") if sorted_anchors else None,
        first_chain_index=sorted_anchors[0].get("chain_head_index") if sorted_anchors else None,
        last_chain_index=sorted_anchors[-1].get("chain_head_index") if sorted_anchors else None,
        errors=errors,
        anchor_results=anchor_results,
    )


def verify_external_anchor_file(
    path: Path,
    public_key_path: Path | None = None,
    *,
    verify_signature: bool = True,
    public_key_data: str | None = None,
    expected_anchor_key_id: str | None = None,
) -> ExternalAnchorVerificationResult:
    """Verify external anchor from file.

    Args:
        path: Path to external anchor JSON file
        public_key_path: Path to public key file
        verify_signature: Whether to verify signature
        public_key_data: The public key's text, used instead of reading
            ``public_key_path``, so a caller that pins the key by
            fingerprint verifies with the bytes it checked.
        expected_anchor_key_id: Fail unless anchor_key_id is this value.

    Returns:
        ExternalAnchorVerificationResult
    """
    # Load anchor file
    try:
        content = path.read_text(encoding="utf-8")
        anchor = loads_strict(content)
    except json.JSONDecodeError as e:
        return ExternalAnchorVerificationResult(
            valid=False,
            errors=[f"Failed to parse anchor JSON: {e}"],
            schema_valid=False,
        )
    except Exception as e:
        return ExternalAnchorVerificationResult(
            valid=False,
            errors=[f"Failed to read anchor file: {e}"],
            schema_valid=False,
        )

    # Load public key if provided
    public_key_bytes = None
    if public_key_data is not None or public_key_path is not None:
        try:
            from specora_verify.signature import load_public_key

            if public_key_data is None and public_key_path is not None:
                public_key_data = public_key_path.read_text(encoding="utf-8")
            public_key = load_public_key(public_key_data or "")

            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            public_key_bytes = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        except ImportError as exc:
            raise CryptoUnavailableError("Anchor signature verification") from exc
        except CryptoUnavailableError:
            raise
        except Exception as e:
            return ExternalAnchorVerificationResult(
                valid=False,
                errors=[f"Failed to load public key: {e}"],
            )

    return verify_external_anchor(
        anchor,
        public_key_bytes=public_key_bytes,
        verify_signature=verify_signature,
        expected_anchor_key_id=expected_anchor_key_id,
    )


def verify_external_anchor_chain_dir(
    directory: Path,
    public_key_path: Path | None = None,
    *,
    verify_signatures: bool = True,
    public_key_data: str | None = None,
    expected_anchor_key_id: str | None = None,
) -> ExternalAnchorChainResult:
    """Verify external anchor chain from directory of anchor files.

    Args:
        directory: Path to directory containing anchor JSON files
        public_key_path: Path to public key file
        verify_signatures: Whether to verify signatures
        public_key_data: The public key's text, used instead of reading
            ``public_key_path``, so a caller that pins the key by
            fingerprint verifies with the bytes it checked.
        expected_anchor_key_id: Fail unless every anchor_key_id is this value.

    Returns:
        ExternalAnchorChainResult
    """
    if not directory.is_dir():
        return ExternalAnchorChainResult(
            valid=False,
            errors=[f"Not a directory: {directory}"],
        )

    # Find all anchor JSON files
    anchor_files = sorted(directory.glob("*.json"))

    if not anchor_files:
        return ExternalAnchorChainResult(
            valid=False,
            errors=[f"No anchor JSON files found in {directory}"],
        )

    # Load all anchors
    anchors: list[dict[str, Any]] = []
    load_errors: list[str] = []

    for anchor_file in anchor_files:
        try:
            content = anchor_file.read_text(encoding="utf-8")
            anchor = loads_strict(content)
            anchors.append(anchor)
        except Exception as e:
            load_errors.append(f"Failed to load {anchor_file.name}: {e}")

    if load_errors:
        return ExternalAnchorChainResult(
            valid=False,
            total_anchors=len(anchor_files),
            errors=load_errors,
        )

    # Load public key if provided
    public_key_bytes = None
    if public_key_data is not None or public_key_path is not None:
        try:
            from specora_verify.signature import load_public_key

            if public_key_data is None and public_key_path is not None:
                public_key_data = public_key_path.read_text(encoding="utf-8")
            public_key = load_public_key(public_key_data or "")

            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            public_key_bytes = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        except ImportError as exc:
            raise CryptoUnavailableError("Anchor signature verification") from exc
        except CryptoUnavailableError:
            raise
        except Exception as e:
            return ExternalAnchorChainResult(
                valid=False,
                errors=[f"Failed to load public key: {e}"],
            )

    return verify_external_anchor_chain(
        anchors,
        public_key_bytes=public_key_bytes,
        verify_signatures=verify_signatures,
        expected_anchor_key_id=expected_anchor_key_id,
    )
