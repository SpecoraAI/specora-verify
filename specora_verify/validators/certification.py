"""Certification attestation validation and verification.

Validates certification attestation structure, generates attestations,
and checks certification bundles for a tier.

What ``check_certification_bundle`` checks: that every artifact the tier
requires is present, that each one parses, that the proof, attestation and
anchor documents pass manifest validation, and that the anchor payload and
anchor receipt bind to the documents they reference. It does NOT test any of
the tier's requirements (the requirement identifiers are labels, and this tool has no
test for them). A bundle that passes is therefore reported as
``VERIFIED_LIMITED`` with limitation ``requirements_not_verified``, and every
requirement is listed as present but not verified, never as met.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from specora_verify.canonical import canonical_json_bytes
from specora_verify.hash import compute_manifest_hash, sha256_hex
from specora_verify.jsonload import DuplicateKeyError, loads_strict
from specora_verify.verdict import FAILED, LIMIT_REQUIREMENTS_NOT_VERIFIED, VERIFIED_LIMITED

# Default certification vectors directory (relative to repo root)
DEFAULT_CERTIFICATION_VECTORS_DIR = Path(__file__).parent.parent / "vectors" / "certification"

# Tier requirement definitions
TIER_REQUIREMENTS: dict[str, list[str]] = {
    "basic": [
        "RCP-66",  # Canonical JSON Determinism
        "RCP-79",  # Manifest Schema Compliance
        "RCP-86",  # Proof Manifest Hash Binding
        "RCP-87",  # Attestation Manifest Hash Binding
        "RCP-88",  # Merkle Root Integrity
        "RCP-94",  # Public Verifier Availability
        "RCP-95",  # Verifier Vector Parity
        "RCP-96",  # Offline Verification Sufficiency
        "RCP-101",  # Cross-Language Vector Parity
        "RCP-103",  # Proof Surface Availability
        "RCP-108",  # Certification Spec Availability
        "RCP-109",  # Certification Attestation Determinism
        "RCP-110",  # Certification Bundle Sufficiency
        "RCP-111",  # Renewal/Revocation Policy Disclosure
        "RCP-112",  # Integrator Enablement Availability
        "RCP-113",  # Certification Scaffold Availability
    ],
    "enterprise": [
        # All basic requirements
        "RCP-66",
        "RCP-79",
        "RCP-86",
        "RCP-87",
        "RCP-88",
        "RCP-94",
        "RCP-95",
        "RCP-96",
        "RCP-101",
        "RCP-103",
        "RCP-108",
        "RCP-109",
        "RCP-110",
        "RCP-111",
        "RCP-112",
        "RCP-113",
        # Enterprise additions
        "RCP-97",  # Anchor Payload Spec Availability
        "RCP-98",  # Anchor Payload Hash Determinism
        "RCP-99",  # Anchor/Manifest Binding
        "RCP-100",  # Anchor Vector Parity
        "RCP-104",  # Anchor Receipt Spec Availability
        "RCP-105",  # Receipt Hash Determinism
        "RCP-106",  # Payload/Receipt Binding
        "RCP-107",  # Receipt Vector Parity
        "RCP-24",  # Routing Determinism
        "RCP-48",  # Replay Availability
    ],
    "regulated": [
        # All enterprise requirements
        "RCP-66",
        "RCP-79",
        "RCP-86",
        "RCP-87",
        "RCP-88",
        "RCP-94",
        "RCP-95",
        "RCP-96",
        "RCP-101",
        "RCP-103",
        "RCP-108",
        "RCP-109",
        "RCP-110",
        "RCP-111",
        "RCP-112",
        "RCP-113",
        "RCP-97",
        "RCP-98",
        "RCP-99",
        "RCP-100",
        "RCP-104",
        "RCP-105",
        "RCP-106",
        "RCP-107",
        "RCP-24",
        "RCP-48",
        # Regulated additions
        "RCP-68",  # TLA+ Model Availability
        "RCP-69",  # TLA+ CI Enforcement
        "RCP-70",  # TLA+ Invariant Coverage
        "RCP-46",  # Audit Export Integrity
        "RCP-51",  # Audit Export Offline Verification
    ],
}

# Written into every generated attestation. The schema has no field for
# "present, not verified", so unverified requirements go to
# requirements_missing and this note says why.
UNVERIFIED_REQUIREMENTS_NOTE = (
    "specora-verify does not test certification requirements. Requirements are "
    "listed as missing because none was verified, not because a test failed. "
    "The bundle's artifacts were checked for presence and structure only."
)

# Required artifacts by tier
TIER_ARTIFACTS: dict[str, list[str]] = {
    "basic": [
        "meta.json",
        "proofs/proof-manifest.json",
        "proofs/attestation-manifest.json",
        "verification/specora-verify-output.json",
    ],
    "enterprise": [
        "meta.json",
        "proofs/proof-manifest.json",
        "proofs/attestation-manifest.json",
        "proofs/anchor-payload.json",
        "proofs/anchor-receipt.json",
        "verification/specora-verify-output.json",
    ],
    "regulated": [
        "meta.json",
        "proofs/proof-manifest.json",
        "proofs/attestation-manifest.json",
        "proofs/anchor-payload.json",
        "proofs/anchor-receipt.json",
        "verification/specora-verify-output.json",
        "optional/tla-summary.json",
    ],
}


# Evidence files named in a certification attestation, by evidence_hashes key.
EVIDENCE_FILES: dict[str, str] = {
    "meta": "meta.json",
    "proof_manifest": "proofs/proof-manifest.json",
    "attestation_manifest": "proofs/attestation-manifest.json",
    "anchor_payload": "proofs/anchor-payload.json",
    "anchor_receipt": "proofs/anchor-receipt.json",
    "verification_output": "verification/specora-verify-output.json",
    "tla_summary": "optional/tla-summary.json",
}

# Wire Spec v1.0 section 2.6: the evidence_hashes keys of an attestation.
WIRE_SPEC_EVIDENCE_KEYS = frozenset(
    {
        "anchor_payload",
        "anchor_receipt",
        "attestation_manifest",
        "proof_manifest",
        "verification_output",
        "meta",
    }
)


def _evidence_keys_for_tier(tier: str) -> list[str]:
    keys = ["meta", "proof_manifest", "attestation_manifest"]
    if tier in ("enterprise", "regulated"):
        keys += ["anchor_payload", "anchor_receipt"]
    keys.append("verification_output")
    if tier == "regulated":
        keys.append("tla_summary")
    return keys


def compute_evidence_hashes(bundle_path: Path, keys: list[str]) -> tuple[dict[str, str], list[str]]:
    """Hash each named evidence file of a bundle (canonical JSON, SHA-256).

    Returns (hashes by key, problems). A missing or unreadable file is a
    problem and has no hash.
    """
    hashes: dict[str, str] = {}
    problems: list[str] = []
    for key in keys:
        rel = EVIDENCE_FILES.get(key)
        if rel is None:
            problems.append(f"evidence_hashes.{key}: not a known evidence file")
            continue
        path = bundle_path / rel
        if not path.is_file():
            problems.append(f"{rel}: missing from the bundle")
            continue
        data, error = _load_object(path)
        if error is not None or data is None:
            problems.append(f"{rel}: {error or 'unreadable'}")
            continue
        hashes[key] = sha256_hex(canonical_json_bytes(data))
    return hashes, problems


def check_attestation_evidence(payload: dict[str, Any], bundle_path: Path) -> list[str]:
    """Compare an attestation's evidence_hashes with the files in a bundle.

    Returns the problems found; an empty list means every listed hash matched
    its file and every evidence file the attestation's tier needs is listed.
    """
    listed = payload.get("evidence_hashes")
    if not isinstance(listed, dict):
        return ["evidence_hashes is not an object; nothing to compare"]
    tier = payload.get("tier")
    needed = _evidence_keys_for_tier(tier) if isinstance(tier, str) else []
    keys = sorted(set(listed) | set(needed))
    computed, problems = compute_evidence_hashes(bundle_path, keys)
    for key in keys:
        if key not in listed:
            problems.append(f"evidence_hashes.{key}: missing from the attestation")
        elif key in computed and computed[key] != listed[key]:
            problems.append(
                f"evidence_hashes.{key}: attestation lists {listed[key]}, "
                f"{EVIDENCE_FILES[key]} hashes to {computed[key]}"
            )
    return problems


@dataclass
class CertificationCheckResult:
    """Result of certification bundle check."""

    valid: bool
    tier: str
    bundle_path: str
    artifacts_found: list[str] = field(default_factory=list)
    artifacts_missing: list[str] = field(default_factory=list)
    artifact_checks: dict[str, str] = field(default_factory=dict)
    requirements_met: list[str] = field(default_factory=list)
    requirements_not_verified: list[str] = field(default_factory=list)
    requirements_missing: list[str] = field(default_factory=list)
    verification_results: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return VERIFIED_LIMITED if self.valid else FAILED

    @property
    def limitations(self) -> list[str]:
        return [LIMIT_REQUIREMENTS_NOT_VERIFIED] if self.valid else []

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "limitations": self.limitations,
            "valid": self.valid,
            "tier": self.tier,
            "bundle_path": self.bundle_path,
            "artifacts_found": self.artifacts_found,
            "artifacts_missing": self.artifacts_missing,
            "artifact_checks": self.artifact_checks,
            "requirements_met": self.requirements_met,
            "requirements_not_verified": self.requirements_not_verified,
            "requirements_missing": self.requirements_missing,
            "verification_results": self.verification_results,
            "errors": self.errors,
        }


@dataclass
class CertificationAttestationResult:
    """Result of attestation validation."""

    valid: bool
    spec_id: str | None = None
    schema_version: str | None = None
    tier: str | None = None
    computed_hash: str | None = None
    expected_hash: str | None = None
    errors: list[str] = field(default_factory=list)
    # True only when evidence_hashes were compared with a bundle's files.
    evidence_checked: bool = False
    # True only when a detached signature over computed_hash was verified.
    signature_checked: bool = False
    verdict: str | None = None
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "verdict": self.verdict,
            "limitations": self.limitations,
            "evidence_checked": self.evidence_checked,
            "signature_checked": self.signature_checked,
            "spec_id": self.spec_id,
            "schema_version": self.schema_version,
            "tier": self.tier,
            "computed_hash": self.computed_hash,
            "expected_hash": self.expected_hash,
            "errors": self.errors,
        }


@dataclass
class CertificationVectorResult:
    """Result for a single certification vector verification."""

    spec_id: str
    version: str
    bytes_match: bool
    hash_match: bool
    computed_hash: str
    expected_hash: str
    errors: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return self.bytes_match and self.hash_match

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "version": self.version,
            "valid": self.valid,
            "bytes_match": self.bytes_match,
            "hash_match": self.hash_match,
            "computed_hash": self.computed_hash,
            "expected_hash": self.expected_hash,
            "errors": self.errors,
        }


@dataclass
class CertificationVectorVerificationResult:
    """Result of certification golden vector verification."""

    valid: bool
    vectors_dir: str
    total: int
    passed: int
    failed: int
    results: list[CertificationVectorResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "vectors_dir": self.vectors_dir,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "results": [r.to_dict() for r in self.results],
            "errors": self.errors,
        }


def _load_object(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a JSON object from ``path``; return (object, None) or (None, error)."""
    try:
        data = loads_strict(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, DuplicateKeyError) as e:
        return None, f"not valid JSON: {e}"
    except RecursionError:
        return None, "not valid JSON: nesting too deep"
    if not isinstance(data, dict):
        return None, f"must be a JSON object, got {type(data).__name__}"
    return data, None


def _check_artifact_contents(
    bundle_path: Path,
    tier: str,
    result: CertificationCheckResult,
) -> None:
    """Check the content of every required artifact that is present.

    Records ``ok`` or the first problem per artifact in
    ``result.artifact_checks`` and appends each problem to ``result.errors``.
    """
    from specora_verify.validators.manifest import validate_manifest

    docs: dict[str, dict[str, Any]] = {}

    def fail(artifact: str, message: str) -> None:
        result.artifact_checks[artifact] = message
        result.errors.append(f"{artifact}: {message}")

    for artifact in result.artifacts_found:
        data, error = _load_object(bundle_path / artifact)
        if error is not None or data is None:
            fail(artifact, error or "unreadable")
            continue
        docs[artifact] = data
        result.artifact_checks[artifact] = "ok"

    meta = docs.get("meta.json")
    if meta is not None and meta.get("tier_requested") != tier:
        fail(
            "meta.json",
            f"tier_requested ({meta.get('tier_requested')}) does not match requested tier ({tier})",
        )

    manifest_specs = {
        "proofs/proof-manifest.json": "proof-manifest",
        "proofs/attestation-manifest.json": "attestation-manifest",
        "proofs/anchor-payload.json": "anchor-payload",
        "proofs/anchor-receipt.json": "anchor-receipt",
    }
    for artifact, spec_id in manifest_specs.items():
        doc = docs.get(artifact)
        if doc is None:
            continue
        check = validate_manifest(doc, spec_id=spec_id)
        if not check.valid:
            fail(artifact, f"not a valid {spec_id}: " + "; ".join(check.errors))

    proof = docs.get("proofs/proof-manifest.json")
    anchor = docs.get("proofs/anchor-payload.json")
    receipt = docs.get("proofs/anchor-receipt.json")
    if anchor is not None and proof is not None:
        proof_hash = compute_manifest_hash(proof)
        if anchor.get("manifest_hash") != proof_hash:
            fail(
                "proofs/anchor-payload.json",
                f"manifest_hash ({anchor.get('manifest_hash')}) is not the hash of "
                f"proofs/proof-manifest.json ({proof_hash})",
            )
        elif anchor.get("root_hash") != proof.get("root_hash"):
            fail(
                "proofs/anchor-payload.json",
                "root_hash does not equal the proof manifest's root_hash",
            )
    if receipt is not None and anchor is not None:
        anchor_hash = compute_manifest_hash(anchor)
        if receipt.get("payload_hash") != anchor_hash:
            fail(
                "proofs/anchor-receipt.json",
                f"payload_hash ({receipt.get('payload_hash')}) is not the hash of "
                f"proofs/anchor-payload.json ({anchor_hash})",
            )

    # The verification output is written by whoever assembled the bundle.
    # Its status is required to be "pass" but is reported as self-reported.
    verify_output = docs.get("verification/specora-verify-output.json")
    if verify_output is not None:
        if verify_output.get("status") == "pass":
            result.verification_results["specora_verify"] = "pass (self-reported, not verified)"
        else:
            result.verification_results["specora_verify"] = "fail"
            fail(
                "verification/specora-verify-output.json",
                "Verification output status is not 'pass'",
            )


def check_certification_bundle(
    bundle_path: Path,
    tier: str,
) -> CertificationCheckResult:
    """Check a certification bundle for a tier.

    Checks presence and content of the tier's artifacts (see module
    docstring). No requirement is tested: ``requirements_met`` is always
    empty. When every check passes, the tier's requirements are listed in
    ``requirements_not_verified`` and the verdict is ``VERIFIED_LIMITED``;
    otherwise they are listed in ``requirements_missing`` and the verdict is
    ``FAILED``.

    Args:
        bundle_path: Path to certification bundle directory
        tier: Tier to check against (basic, enterprise, regulated)

    Returns:
        CertificationCheckResult with check details
    """
    result = CertificationCheckResult(
        valid=True,
        tier=tier,
        bundle_path=str(bundle_path),
    )

    # Validate tier
    if tier not in TIER_REQUIREMENTS:
        result.valid = False
        result.errors.append(f"Unknown tier: {tier}. Must be basic, enterprise, or regulated.")
        return result

    # Check required artifacts exist
    required_artifacts = TIER_ARTIFACTS.get(tier, [])
    for artifact in required_artifacts:
        artifact_path = bundle_path / artifact
        if artifact_path.is_file():
            result.artifacts_found.append(artifact)
        else:
            result.artifacts_missing.append(artifact)

    if result.artifacts_missing:
        result.valid = False
        result.errors.append(f"Missing required artifacts: {', '.join(result.artifacts_missing)}")

    _check_artifact_contents(bundle_path, tier, result)
    if any(status != "ok" for status in result.artifact_checks.values()):
        result.valid = False

    # No requirement is tested by this tool, so none is ever reported as met.
    tier_requirements = TIER_REQUIREMENTS.get(tier, [])
    if result.valid:
        result.requirements_not_verified = tier_requirements.copy()
    else:
        result.requirements_missing = tier_requirements.copy()

    return result


# Tiers a certification attestation may carry (Wire Spec v1.0 section 2.6).
# certify scaffold and certify check also accept basic and regulated.
ATTESTABLE_TIERS = ("enterprise",)


def generate_attestation(
    bundle_path: Path,
    tier: str,
    issued_at: str,
    integration_name: str,
    integration_version: str,
    proof_surface_url: str = "https://specora.ai/proof",
    vendor_id: str | None = None,
    ci_badges: list[str] | None = None,
    specora_verify_version: str = "1.0.0",
    node_verifier_commit: str | None = None,
) -> dict[str, Any]:
    """Generate a certification attestation for a bundle.

    Args:
        bundle_path: Path to certification bundle
        tier: Certification tier
        issued_at: ISO8601 timestamp for attestation
        integration_name: Integration identifier
        integration_version: Integration version
        proof_surface_url: URL to proof surface
        vendor_id: Optional vendor UUID
        ci_badges: List of CI badge URLs
        specora_verify_version: Version of specora-verify used
        node_verifier_commit: Optional Node.js verifier commit

    Returns:
        Attestation dictionary

    Raises:
        ValueError: ``tier`` is not one Wire Spec v1.0 section 2.6 allows
            in an attestation (only ``enterprise``).
    """
    if tier not in ATTESTABLE_TIERS:
        raise ValueError(
            f"No attestation is defined for the {tier!r} tier: Wire Spec v1.0 section 2.6 "
            "allows only " + ", ".join(ATTESTABLE_TIERS)
        )
    # Check bundle first
    check_result = check_certification_bundle(bundle_path, tier)

    # Compute evidence hashes over the files that are present
    evidence_hashes, _ = compute_evidence_hashes(
        bundle_path,
        [k for k in _evidence_keys_for_tier(tier) if (bundle_path / EVIDENCE_FILES[k]).is_file()],
    )

    # Build attestation
    integration: dict[str, Any] = {
        "name": integration_name,
        "version": integration_version,
    }
    if vendor_id:
        integration["vendor_id"] = vendor_id

    verified_by: dict[str, Any] = {
        "specora_verify_version": specora_verify_version,
    }
    if node_verifier_commit:
        verified_by["node_verifier_commit"] = node_verifier_commit

    attestation: dict[str, Any] = {
        "spec_id": "certification-attestation",
        "schema_version": "1.0.0",
        "issued_at": issued_at,
        "tier": tier,
        "integration": integration,
        "evidence_hashes": evidence_hashes,
        "proof_surface_url": proof_surface_url,
        "ci_badges": ci_badges or [],
        "verified_by": verified_by,
        "requirements_met": sorted(check_result.requirements_met),
        "requirements_missing": sorted(
            check_result.requirements_missing + check_result.requirements_not_verified
        ),
        "notes": UNVERIFIED_REQUIREMENTS_NOTE,
    }

    return attestation


def validate_attestation(
    payload: dict[str, Any],
    *,
    expected_hash: str | None = None,
) -> CertificationAttestationResult:
    """Validate a certification attestation against Wire Spec v1.0 section 2.6.

    Checks every field the spec names, its type and form, and that no other
    field is present. It does not check the evidence the attestation points
    to; see :func:`check_attestation_evidence`.

    Args:
        payload: Attestation dictionary to validate
        expected_hash: Optional expected SHA-256 hash

    Returns:
        CertificationAttestationResult with validation details
    """
    import re

    errors: list[str] = []
    hex64 = re.compile(r"^[0-9a-f]{64}$")
    uuid = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    timestamp = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

    def nonempty_str(value: Any) -> bool:
        return isinstance(value, str) and value != ""

    def str_list(value: Any) -> bool:
        return isinstance(value, list) and all(isinstance(v, str) for v in value)

    required_fields = [
        "spec_id",
        "schema_version",
        "issued_at",
        "tier",
        "integration",
        "evidence_hashes",
        "proof_surface_url",
        "ci_badges",
        "verified_by",
        "requirements_met",
        "requirements_missing",
        "notes",
    ]
    for field_name in required_fields:
        if field_name not in payload:
            errors.append(f"Missing required field: {field_name}")
    for field_name in sorted(set(payload) - set(required_fields)):
        errors.append(f"Field not defined by the spec: {field_name}")

    spec_id = payload.get("spec_id")
    if spec_id != "certification-attestation":
        errors.append(f"Invalid spec_id: expected 'certification-attestation', got '{spec_id}'")

    schema_version = payload.get("schema_version")
    if schema_version != "1.0.0":
        errors.append(f"Unsupported schema_version: {schema_version}")

    tier = payload.get("tier")
    if tier != "enterprise":
        errors.append(f"Invalid tier: {tier} (Wire Spec v1.0 defines only 'enterprise')")

    if "issued_at" in payload and not (
        isinstance(payload["issued_at"], str) and timestamp.fullmatch(payload["issued_at"])
    ):
        errors.append("issued_at must be an RFC 3339 UTC timestamp ending in Z")

    integration = payload.get("integration")
    if "integration" in payload:
        if not isinstance(integration, dict):
            errors.append("integration must be an object")
        else:
            if set(integration) != {"name", "vendor_id", "version"}:
                errors.append("integration must have exactly: name, vendor_id, version")
            if not nonempty_str(integration.get("name")):
                errors.append("integration.name must be a non-empty string")
            if not nonempty_str(integration.get("version")):
                errors.append("integration.version must be a non-empty string")
            vendor = integration.get("vendor_id")
            if not (isinstance(vendor, str) and uuid.fullmatch(vendor)):
                errors.append("integration.vendor_id must be a lowercase UUID")

    evidence = payload.get("evidence_hashes")
    if "evidence_hashes" in payload:
        if not isinstance(evidence, dict):
            errors.append("evidence_hashes must be an object")
        else:
            if set(evidence) != WIRE_SPEC_EVIDENCE_KEYS:
                errors.append(
                    "evidence_hashes must have exactly: "
                    + ", ".join(sorted(WIRE_SPEC_EVIDENCE_KEYS))
                )
            for key, value in sorted(evidence.items()):
                if not (isinstance(value, str) and hex64.fullmatch(value)):
                    errors.append(f"evidence_hashes.{key} must be 64 lowercase hex characters")

    if "proof_surface_url" in payload and not nonempty_str(payload["proof_surface_url"]):
        errors.append("proof_surface_url must be a non-empty string")
    if "ci_badges" in payload and not str_list(payload["ci_badges"]):
        errors.append("ci_badges must be an array of strings")

    verified_by = payload.get("verified_by")
    if "verified_by" in payload:
        if not isinstance(verified_by, dict):
            errors.append("verified_by must be an object")
        else:
            if set(verified_by) != {"specora_verify_version", "node_verifier_commit"}:
                errors.append(
                    "verified_by must have exactly: specora_verify_version, node_verifier_commit"
                )
            for key in ("specora_verify_version", "node_verifier_commit"):
                if not nonempty_str(verified_by.get(key)):
                    errors.append(f"verified_by.{key} must be a non-empty string")

    for key in ("requirements_met", "requirements_missing"):
        if key in payload and not str_list(payload[key]):
            errors.append(f"{key} must be an array of strings")

    if (
        "notes" in payload
        and payload["notes"] is not None
        and not isinstance(payload["notes"], str)
    ):
        errors.append("notes must be a string or null")

    # Compute hash
    canonical = canonical_json_bytes(payload)
    computed_hash = sha256_hex(canonical)

    # Check expected hash if provided
    if expected_hash is not None and computed_hash != expected_hash:
        errors.append(f"Hash mismatch: computed {computed_hash}, expected {expected_hash}")

    # Check requirements_missing is empty for valid attestation
    requirements_missing = payload.get("requirements_missing", [])
    if requirements_missing:
        errors.append(f"Attestation has missing requirements: {requirements_missing}")

    return CertificationAttestationResult(
        valid=len(errors) == 0,
        spec_id=spec_id if isinstance(spec_id, str) else None,
        schema_version=schema_version if isinstance(schema_version, str) else None,
        tier=tier if isinstance(tier, str) else None,
        computed_hash=computed_hash,
        expected_hash=expected_hash,
        errors=errors,
    )


def _load_certification_vector_files(
    vectors_dir: Path,
    spec_id: str,
    version: str,
) -> tuple[dict[str, Any] | None, bytes | None, str | None, list[str]]:
    """Load the three vector files for a certification spec."""
    errors: list[str] = []

    json_file = vectors_dir / f"{spec_id}-{version}.json"
    canonical_file = vectors_dir / f"{spec_id}-{version}.canonical.json"
    sha256_file = vectors_dir / f"{spec_id}-{version}.sha256.txt"

    payload = None
    if json_file.exists():
        try:
            payload = loads_strict(json_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            errors.append(f"Failed to parse {json_file.name}: {e}")
    else:
        errors.append(f"Vector file not found: {json_file.name}")

    canonical_bytes = None
    if canonical_file.exists():
        canonical_bytes = canonical_file.read_bytes()
    else:
        errors.append(f"Canonical file not found: {canonical_file.name}")

    expected_hash = None
    if sha256_file.exists():
        expected_hash = sha256_file.read_text(encoding="utf-8").strip()
    else:
        errors.append(f"Hash file not found: {sha256_file.name}")

    return payload, canonical_bytes, expected_hash, errors


def verify_single_certification_vector(
    vectors_dir: Path,
    spec_id: str,
    version: str,
) -> CertificationVectorResult:
    """Verify a single certification golden vector."""
    payload, expected_bytes, expected_hash, load_errors = _load_certification_vector_files(
        vectors_dir, spec_id, version
    )

    if load_errors or payload is None or expected_bytes is None or expected_hash is None:
        return CertificationVectorResult(
            spec_id=spec_id,
            version=version,
            bytes_match=False,
            hash_match=False,
            computed_hash="",
            expected_hash=expected_hash or "",
            errors=load_errors,
        )

    computed_bytes = canonical_json_bytes(payload)
    computed_hash = sha256_hex(computed_bytes)

    bytes_match = computed_bytes == expected_bytes
    hash_match = computed_hash == expected_hash

    errors: list[str] = []
    if not bytes_match:
        errors.append(
            f"Canonical bytes mismatch for {spec_id} v{version}. "
            f"Computed {len(computed_bytes)} bytes, expected {len(expected_bytes)} bytes."
        )
    if not hash_match:
        errors.append(
            f"Hash mismatch for {spec_id} v{version}. "
            f"Computed {computed_hash}, expected {expected_hash}."
        )

    return CertificationVectorResult(
        spec_id=spec_id,
        version=version,
        bytes_match=bytes_match,
        hash_match=hash_match,
        computed_hash=computed_hash,
        expected_hash=expected_hash,
        errors=errors,
    )


def verify_certification_vectors(
    vectors_dir: Path | str | None = None,
) -> CertificationVectorVerificationResult:
    """Verify all certification golden vectors.

    Args:
        vectors_dir: Path to certification vectors directory (default: bundled)

    Returns:
        CertificationVectorVerificationResult with all verification details
    """
    if vectors_dir is None:
        vectors_dir = DEFAULT_CERTIFICATION_VECTORS_DIR
    elif isinstance(vectors_dir, str):
        vectors_dir = Path(vectors_dir)

    result = CertificationVectorVerificationResult(
        valid=True,
        vectors_dir=str(vectors_dir),
        total=0,
        passed=0,
        failed=0,
    )

    if not vectors_dir.exists():
        result.valid = False
        result.errors.append(f"Certification vectors directory not found: {vectors_dir}")
        return result

    # Known certification vectors to verify
    known_vectors = [
        ("certification-attestation", "1.0.0"),
    ]

    for spec_id, version in known_vectors:
        vector_result = verify_single_certification_vector(vectors_dir, spec_id, version)
        result.results.append(vector_result)
        result.total += 1

        if vector_result.valid:
            result.passed += 1
        else:
            result.failed += 1
            result.valid = False
            result.errors.extend(vector_result.errors)

    return result
