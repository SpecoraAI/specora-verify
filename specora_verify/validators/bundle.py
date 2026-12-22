"""Bundle (ZIP) verification.

Verifies the integrity of Specora proof bundles exported from the platform.
A bundle is a ZIP file containing:
- manifest.json: Bundle manifest with artifact hashes
- Various NDJSON and JSON files referenced in the manifest
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from specora_verify.hash import compute_manifest_hash
from specora_verify.jsonload import DuplicateKeyError, loads_strict
from specora_verify.validators.extract import ExtractionError, extract_scanned
from specora_verify.validators.zipscan import EntryDigest, scan_archive
from specora_verify.verdict import (
    ERROR,
    FAILED,
    LIMIT_NOT_AUTHENTICATED,
    NO_EVIDENCE,
    VERIFIED,
    VERIFIED_LIMITED,
)

MANIFEST_NAME = "manifest.json"

# Default limit on the archive's file size and on the total size its entries
# declare uncompressed (1 GiB). Raise it with ``--max-uncompressed-bytes`` or
# the ``max_uncompressed_bytes`` argument.
DEFAULT_MAX_UNCOMPRESSED_BYTES = 1024**3

# Bundle manifest schema versions this verifier knows how to interpret. A
# manifest that declares any other version, or none, is rejected: the tool
# cannot know what a different format promises, so it must not report it as
# checked.
SUPPORTED_BUNDLE_SCHEMA_VERSIONS: tuple[str, ...] = ("1.1.0",)


@dataclass
class ArtifactVerification:
    """Result of verifying a single artifact in the bundle."""

    name: str
    declared_hash: str
    computed_hash: str
    size_bytes: int
    valid: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "declared_hash": self.declared_hash,
            "computed_hash": self.computed_hash,
            "size_bytes": self.size_bytes,
            "valid": self.valid,
            "error": self.error,
        }


@dataclass
class BundleVerificationResult:
    """Result of bundle verification.

    ``valid`` means the integrity checks passed over at least one artifact:
    every artifact the manifest lists is present and matches its hash and
    size, and the archive holds no file the manifest does not list.

    ``authenticated`` is always false today. The bundle format carries no
    signature that this tool verifies, so a bundle that passes the integrity
    checks is reported as integrity-checked but NOT authenticated
    (verdict ``VERIFIED_LIMITED`` with limitation ``not_authenticated``).
    """

    valid: bool
    bundle_path: str
    manifest_valid: bool = False
    manifest_hash: str | None = None
    schema_version: str | None = None
    schema_version_supported: bool | None = None
    artifacts_checked: int = 0
    artifacts_verified: int = 0
    artifacts_failed: int = 0
    authenticated: bool = False
    unlisted_entries: list[str] = field(default_factory=list)
    artifacts: list[ArtifactVerification] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # Set when extraction was asked for: where the verified tree was written,
    # or why nothing was written.
    extracted_to: str | None = None
    extraction_error: str | None = None
    # True when the verdict allowed extraction and it was attempted, so an
    # extraction_error is an operational error, not a refusal.
    extraction_attempted: bool = field(default=False, repr=False, compare=False)
    # True when the file is an evidence package, which is another format with
    # its own command. No bundle check applies to it, so the verdict is ERROR.
    is_evidence_package: bool = False

    @property
    def no_evidence(self) -> bool:
        """True when the manifest was readable but listed zero artifacts."""
        return self.manifest_valid and self.artifacts_checked == 0 and not self.errors

    @property
    def verdict(self) -> str:
        if self.is_evidence_package:
            return ERROR
        if self.no_evidence:
            return NO_EVIDENCE
        if not self.valid:
            return FAILED
        if not self.authenticated:
            return VERIFIED_LIMITED
        return VERIFIED

    @property
    def limitations(self) -> list[str]:
        if self.verdict == VERIFIED_LIMITED:
            return [LIMIT_NOT_AUTHENTICATED]
        return []

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "limitations": self.limitations,
            "valid": self.valid,
            "authenticated": self.authenticated,
            "bundle_path": self.bundle_path,
            "manifest_valid": self.manifest_valid,
            "manifest_hash": self.manifest_hash,
            "schema_version": self.schema_version,
            "schema_version_supported": self.schema_version_supported,
            "supported_schema_versions": list(SUPPORTED_BUNDLE_SCHEMA_VERSIONS),
            "artifacts_checked": self.artifacts_checked,
            "artifacts_verified": self.artifacts_verified,
            "artifacts_failed": self.artifacts_failed,
            "unlisted_entries": self.unlisted_entries,
            "artifacts": [a.to_dict() for a in self.artifacts],
            "errors": self.errors,
            "extracted_to": self.extracted_to,
            "extraction_error": self.extraction_error,
        }


def _verify_artifact(
    digests: dict[str, EntryDigest],
    artifact: dict[str, Any],
) -> ArtifactVerification:
    """Verify a single artifact in the bundle.

    Args:
        digests: SHA-256 and size of every entry, from ``scan_archive``, which
            decompressed each entry itself after checking that the archive is
            in the canonical subset
        artifact: Artifact entry from manifest (name, sha256, size_bytes, etc.)

    Returns:
        ArtifactVerification with results
    """
    name = artifact.get("name")
    declared_hash = artifact.get("sha256")
    declared_size = artifact.get("size_bytes")

    entry_errors: list[str] = []
    if not isinstance(name, str) or not name:
        entry_errors.append("artifact entry has no 'name' string")
    if not isinstance(declared_hash, str) or not declared_hash:
        entry_errors.append("artifact entry has no 'sha256' string")
    if declared_size is not None and (
        isinstance(declared_size, bool) or not isinstance(declared_size, int)
    ):
        entry_errors.append("artifact entry 'size_bytes' is not an integer")
    if entry_errors:
        return ArtifactVerification(
            name=name if isinstance(name, str) else repr(name),
            declared_hash=declared_hash if isinstance(declared_hash, str) else "",
            computed_hash="",
            size_bytes=0,
            valid=False,
            error="; ".join(entry_errors),
        )
    assert isinstance(name, str) and isinstance(declared_hash, str)

    digest = digests.get(name)
    if digest is None:
        return ArtifactVerification(
            name=name,
            declared_hash=declared_hash,
            computed_hash="",
            size_bytes=0,
            valid=False,
            error=f"File not found in bundle: {name}",
        )

    computed_hash = digest.sha256
    actual_size = digest.size

    errors: list[str] = []
    if computed_hash != declared_hash:
        errors.append(f"Hash mismatch: computed {computed_hash}, declared {declared_hash}")
    if declared_size is not None and actual_size != declared_size:
        errors.append(f"Size mismatch: actual {actual_size}, declared {declared_size}")

    return ArtifactVerification(
        name=name,
        declared_hash=declared_hash,
        computed_hash=computed_hash,
        size_bytes=actual_size,
        valid=len(errors) == 0,
        error="; ".join(errors) if errors else None,
    )


def verify_bundle(
    bundle_path: Path | str,
    *,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    extract_to: Path | str | None = None,
    allow_unauthenticated: bool = False,
) -> BundleVerificationResult:
    """Verify a Specora proof bundle ZIP.

    Verification steps:
    1. Refuse an archive file larger than ``max_uncompressed_bytes``
    2. Accept only a canonical ZIP (``zipscan.scan_archive``, which lists the
       rules): one end record, entries back to back, local headers equal to
       the central directory, allow-listed extra fields, regular files and
       directories only, safe and unambiguous names. Each entry is
       decompressed and hashed here, within the size limit
    4. Parse manifest.json (must be a JSON object with no repeated keys and an
       ``artifacts`` list)
    5. Require a ``schema_version`` listed in SUPPORTED_BUNDLE_SCHEMA_VERSIONS
    6. Verify each listed artifact is present and matches its SHA-256 and size
    7. Reject archive entries the manifest does not list
    8. Compute manifest hash
    9. Only if ``extract_to`` is given and the verdict is a full pass: write
       exactly the checked bytes under ``extract_to`` (see
       ``extract.extract_scanned``). A full pass is ``VERIFIED``, or
       ``VERIFIED_LIMITED`` with only ``not_authenticated`` when
       ``allow_unauthenticated`` is true; it is the verdict that exits 0

    A manifest that lists zero artifacts yields verdict ``NO_EVIDENCE``.
    No signature is verified, so a bundle that passes every step yields
    ``VERIFIED_LIMITED`` with limitation ``not_authenticated``.

    Args:
        bundle_path: Path to bundle ZIP file
        max_uncompressed_bytes: Limit on the archive's size and on the total
            uncompressed size of its entries
        extract_to: Folder to create and fill with the verified files when
            the verdict is a full pass (see step 9); nothing is written
            otherwise
        allow_unauthenticated: Accept the ``not_authenticated`` limitation
            for extraction, as ``--allow-unauthenticated`` does for the exit
            code

    Returns:
        BundleVerificationResult with all verification details
    """
    if isinstance(bundle_path, str):
        bundle_path = Path(bundle_path)

    result = BundleVerificationResult(
        valid=True,
        bundle_path=str(bundle_path),
    )

    # Check file exists
    if not bundle_path.is_file():
        result.valid = False
        result.errors.append(f"Bundle file not found: {bundle_path}")
        return result

    size = bundle_path.stat().st_size
    if size > max_uncompressed_bytes:
        result.valid = False
        result.errors.append(
            f"Archive is {size} bytes, more than the limit of {max_uncompressed_bytes} "
            "(raise it with --max-uncompressed-bytes)"
        )
        return result

    # Read the file once; every later check reads these same bytes.
    raw = bundle_path.read_bytes()
    scan = scan_archive(raw, max_uncompressed_bytes, keep=frozenset({MANIFEST_NAME}))
    if scan.errors:
        result.valid = False
        result.errors.extend(scan.errors)
        return result
    names = scan.names
    digests = scan.digests

    # An evidence package also holds a manifest.json, in another format.
    # Imported here because that package reads archives with zipscan too.
    from specora_verify.evidence_package.archive import evidence_package_schema

    if evidence_package_schema(raw, scan) is not None:
        result.valid = False
        result.is_evidence_package = True
        result.errors.append(
            "This file is a Specora evidence package, not a proof bundle. Nothing was verified. "
            "Check it with: specora-verify package verify <file> --public-key <key> --key-id <id>"
        )
        return result

    # Check for manifest.json
    if MANIFEST_NAME not in digests:
        result.valid = False
        result.errors.append("manifest.json not found in bundle")
        return result
    if MANIFEST_NAME not in scan.kept:
        result.valid = False
        result.errors.append("manifest.json is larger than 1 MiB")
        return result

    # Parse the manifest bytes the archive scan decompressed and checked.
    try:
        manifest = loads_strict(scan.kept[MANIFEST_NAME].decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, DuplicateKeyError) as e:
        result.valid = False
        result.errors.append(f"Failed to parse manifest.json: {e}")
        return result
    except RecursionError:
        result.valid = False
        result.errors.append("Failed to parse manifest.json: nesting too deep")
        return result

    if not isinstance(manifest, dict):
        result.valid = False
        result.errors.append(f"manifest.json must be a JSON object, got {type(manifest).__name__}")
        return result

    artifacts = manifest.get("artifacts", [])
    if not isinstance(artifacts, list):
        result.valid = False
        result.errors.append(f"manifest 'artifacts' must be a list, got {type(artifacts).__name__}")
        return result

    # The declared format version decides what the manifest means, so an
    # unknown or missing version stops verification here.
    schema_version = manifest.get("schema_version")
    result.schema_version = schema_version if isinstance(schema_version, str) else None
    supported = ", ".join(SUPPORTED_BUNDLE_SCHEMA_VERSIONS)
    if "schema_version" not in manifest:
        version_error = f"manifest.json has no schema_version (supported: {supported})"
    elif not isinstance(schema_version, str):
        version_error = (
            f"manifest.json schema_version must be a string, got "
            f"{type(schema_version).__name__} (supported: {supported})"
        )
    elif schema_version not in SUPPORTED_BUNDLE_SCHEMA_VERSIONS:
        version_error = (
            f"Unsupported bundle schema_version '{schema_version}' (supported: {supported})"
        )
    else:
        version_error = None
    if version_error is not None:
        result.schema_version_supported = False
        result.valid = False
        result.errors.append(version_error)
        return result
    result.schema_version_supported = True
    result.manifest_valid = True
    result.manifest_hash = compute_manifest_hash(manifest)

    # Verify artifacts
    listed: Counter[str] = Counter()
    for artifact in artifacts:
        result.artifacts_checked += 1
        if not isinstance(artifact, dict):
            artifact_result = ArtifactVerification(
                name=repr(artifact),
                declared_hash="",
                computed_hash="",
                size_bytes=0,
                valid=False,
                error="artifact entry is not a JSON object",
            )
        else:
            artifact_result = _verify_artifact(digests, artifact)
            if isinstance(artifact.get("name"), str):
                listed[artifact["name"]] += 1
        result.artifacts.append(artifact_result)

        if artifact_result.valid:
            result.artifacts_verified += 1
        else:
            result.artifacts_failed += 1
            result.valid = False
            if artifact_result.error:
                result.errors.append(f"Artifact '{artifact_result.name}': {artifact_result.error}")

    repeated = sorted(n for n, c in listed.items() if c > 1)
    if repeated:
        result.valid = False
        result.errors.append(
            "Manifest lists the same artifact more than once: " + ", ".join(repeated)
        )

    # Every file in the archive must be listed in the manifest.
    unlisted = sorted(
        n for n in names if n != MANIFEST_NAME and not n.endswith("/") and n not in listed
    )
    if unlisted:
        result.unlisted_entries = unlisted
        result.valid = False
        result.errors.append(
            "Archive contains files not listed in the manifest: " + ", ".join(unlisted)
        )

    if result.artifacts_checked == 0:
        # Nothing was checked, so this can never be a pass.
        result.valid = False

    if extract_to is not None:
        full_pass = result.verdict == VERIFIED or (
            result.verdict == VERIFIED_LIMITED
            and allow_unauthenticated
            and result.limitations == [LIMIT_NOT_AUTHENTICATED]
        )
        if not result.valid:
            result.extraction_error = "Verification did not pass; nothing was extracted"
        elif not full_pass:
            result.extraction_error = (
                "The bundle is not authenticated, so the verdict is not a full pass and "
                "nothing was extracted; --allow-unauthenticated accepts that"
            )
        else:
            result.extraction_attempted = True
            try:
                extract_scanned(raw, scan, extract_to)
                result.extracted_to = str(extract_to)
            except ExtractionError as exc:
                result.extraction_error = str(exc)

    return result
