"""Command-line interface for specora-verify.

Usage:
    specora-verify verify --artifact <file> --signature <sig.b64> --public-key <key.pem>
    specora-verify verify-log --log <file> [--public-key <key.pem>]
    specora-verify verify-external-anchor <file> [--public-key <key.pem>] [--skip-signature]
    specora-verify verify-external-anchor-chain <dir> [--public-key <key.pem>] [--skip-signatures]
    specora-verify emit-receipt --artifact <file> [--signature <sig.b64>]
        [--public-key <key.pem>] [--out <receipt.json>]
    specora-verify canonicalize <file>
    specora-verify key-info --public-key <key.pem>
    specora-verify vectors verify [--vectors-dir DIR]
    specora-verify manifest hash <file>
    specora-verify manifest verify <file> [--expected-hash HASH] [--spec-id ID]
        [--schema-version VER]
    specora-verify bundle verify <file>
    specora-verify anchor vectors verify [--vectors-dir DIR]
    specora-verify anchor hash <file>
    specora-verify anchor verify <file> [--expected HASH]
    specora-verify receipt vectors verify [--vectors-dir DIR]
    specora-verify receipt hash <file>
    specora-verify receipt verify <file> [--expected HASH]
    specora-verify certify scaffold --tier <basic|enterprise|regulated> --name <name>
        --version <ver> [--out <dir>]
    specora-verify certify check --tier <basic|enterprise|regulated> --bundle <path>
    specora-verify certify attest --tier enterprise --bundle <path> --out <attestation.json>
    specora-verify certify vectors verify [--vectors-dir DIR]
    specora-verify certify hash <file>
    specora-verify stp init [--runtime <runtime>] [--org-id <uuid>] [--out <dir>]
    specora-verify stp verify <file> [--schema <type>] [--strict] [--check-seal]
    specora-verify stp simulate <file> [--policy <file>] [--trust-score <0-100>]
    specora-verify stp inspect <file> [--show-seal] [--show-chain] [--show-canonical]
    specora-verify stp vectors verify [--vectors-dir DIR]
    specora-verify stp hash <file>
    specora-verify stp certify scaffold --tier <compatible|governed|enterprise>
        --adapter-name <name> [--out <dir>]
    specora-verify stp certify check --tier <compatible|governed|enterprise> --bundle <path>
    specora-verify stp certify attest --tier <...> --bundle <path>
        --out <attestation.json> --issued-at <ts>
    specora-verify stp certify verify <file> [--expected HASH]
    specora-verify stp certify vectors verify [--vectors-dir DIR]
    specora-verify mirror verify-latest [--github-repo REPO] [--s3-url URL]
        [--dns-fqdn FQDN] [--quorum N]
    specora-verify mirror verify-anchors --since DATE [--github-repo REPO]
        [--s3-prefix URL] [--quorum N]
    specora-verify regulatory-export verify <file>
        (--public-key-file <key> | --public-keys-json <keys.json>) [--expect-fingerprint SHA256]
    specora-verify package verify <file> --public-key <key> --key-id <id>
        [--expect-fingerprint SHA256]

Global Options:
    --ci                        CI mode: map WARN exit code to FAIL (exit 2)
    --revocation-list <file>    Path to offline key revocation list JSON
    --require-trusted-key       Fail if key is not explicitly active in revocation list

Exit codes:
    0 - PASS (every check ran and passed, over at least one item)
    1 - WARN (a check did not run, e.g. no key supplied or bundle not
        authenticated; retired key, unknown key trust, some sources unreachable)
    2 - FAIL (verification failed, revoked key, hash mismatch, or zero items)
    3 - ERROR (no verdict: bad arguments, file not found, parse error,
        cryptography missing, quorum failure, internal error)

Verdicts (see specora_verify.verdict): VERIFIED, VERIFIED_LIMITED, FAILED,
NO_EVIDENCE, NOT_VERIFIED, ERROR.

CI Mode:
    With --ci, WARN (1) is mapped to FAIL (2) for pipeline compatibility.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

from specora_verify import __version__, _signals
from specora_verify._entry import INTERRUPTED_MESSAGE as _INTERRUPTED
from specora_verify.canonical import canonical_json_str
from specora_verify.errors import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_PASS,
    EXIT_WARN,
    exit_code_name,
    map_exit_code_for_ci,
)
from specora_verify.hash import compute_manifest_hash
from specora_verify.jsonload import DuplicateKeyError, loads_strict
from specora_verify.output import (
    format_anchor_result,
    format_anchor_vectors_result,
    format_bundle_result,
    format_certification_attestation_result,
    format_certification_check_result,
    format_certification_vectors_result,
    format_chain_result,
    format_error,
    format_hash_result,
    format_key_info,
    format_manifest_result,
    format_receipt_result,
    format_receipt_vectors_result,
    format_signature_result,
    format_stp_certification_attestation_result,
    format_stp_certification_check_result,
    format_stp_certification_scaffold_result,
    format_stp_certification_vectors_result,
    format_stp_init_result,
    format_stp_inspect_result,
    format_stp_simulate_result,
    format_stp_vectors_result,
    format_stp_verify_result,
    format_vectors_result,
)
from specora_verify.stp_contracts import STP_RUNTIME_TYPES
from specora_verify.validators.anchor import validate_anchor_payload, verify_anchor_vectors
from specora_verify.validators.bundle import verify_bundle
from specora_verify.validators.certification import (
    ATTESTABLE_TIERS,
    check_certification_bundle,
    generate_attestation,
    validate_attestation,
    verify_certification_vectors,
)
from specora_verify.validators.manifest import validate_manifest
from specora_verify.validators.receipt import validate_receipt, verify_receipt_vectors
from specora_verify.validators.stp import (
    generate_stp_scaffold,
    inspect_stp_artifact,
    simulate_stp_decision,
    validate_stp_message,
    verify_stp_vectors,
)
from specora_verify.validators.stp_certification import (
    check_stp_certification_bundle,
    generate_stp_certification_attestation,
    generate_stp_certification_scaffold,
    validate_stp_certification_attestation,
    verify_stp_certification_vectors,
)
from specora_verify.validators.vectors import verify_vectors


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors exit 3 (ERROR), not 2 (FAIL).

    Exit 2 means a verification ran and failed. A malformed command line
    is not a verification result, so it must not share that code.
    """

    # Set by main() when the command line asks for JSON output, so a usage
    # error is still reported as one JSON document on stdout.
    json_requested = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # No abbreviated options: "--fo json" is a usage error, not --format.
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        _signals.hold()  # the result (a usage error) is decided
        self.print_usage(sys.stderr)
        if _Parser.json_requested:
            print(_usage_error_document(message))
        elif self.prog.partition(" ")[2] in _TEXT_VERDICT_COMMANDS:
            # As in JSON, a usage error of a verification command is the
            # verdict ERROR: nothing was verified.
            print("Verdict: ERROR")
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _usage_error_document(message: str) -> str:
    """The one JSON document a usage error prints under --format json."""
    from specora_verify.verdict import ERROR

    return json.dumps(
        {
            "valid": False,
            "verdict": ERROR,
            "limitations": [],
            "exit_code": EXIT_ERROR,
            "error": {"status": "error", "code": "USAGE_ERROR", "message": message},
        },
        indent=2,
    )


def _asks_for_json(words: list[str]) -> bool:
    """True when the command line asks for --format json, in any spelling."""
    from specora_verify._entry import asks_for_json

    return asks_for_json(words)


def _incomplete_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """A command with a missing subcommand: help text, or one JSON error document."""
    if getattr(args, "format", "text") == "json":
        words = _command_path(args) or "specora-verify"
        print(
            _usage_error_document(
                f"'{words}' needs a subcommand; run it with --help to list them. "
                "Nothing was verified."
            )
        )
    else:
        parser.print_help()
    return EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with all subcommands."""
    parser = _Parser(
        prog="specora-verify",
        description=(
            "Specora Public Manifest Verifier CLI - Verify proof manifests and bundles offline"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"specora-verify {__version__}",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="CI mode: map WARN exit code to FAIL (exit 2) for pipeline compatibility",
    )
    parser.add_argument(
        "--revocation-list",
        type=_path_value,
        help="Path to offline key revocation list JSON for trust verification",
    )
    parser.add_argument(
        "--require-trusted-key",
        action="store_true",
        help="Fail if key is not explicitly active in revocation list",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # verify command (signature verification)
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify Ed25519 signature on artifact",
    )
    verify_parser.add_argument(
        "--artifact",
        type=_path_value,
        required=True,
        help="Path to artifact JSON file",
    )
    verify_parser.add_argument(
        "--signature",
        type=_path_value,
        required=True,
        help="Path to signature file (base64 encoded)",
    )
    verify_parser.add_argument(
        "--public-key",
        type=_input_path,
        required=True,
        help="Path to public key file (PEM or base64)",
    )

    # verify-log command (chain verification)
    verify_log_parser = subparsers.add_parser(
        "verify-log",
        help="Verify transparency chain integrity offline",
    )
    verify_log_parser.add_argument(
        "--log",
        type=_path_value,
        required=True,
        help="Path to transparency log file (JSON array or NDJSON)",
    )
    verify_log_parser.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to public key file for signature verification (optional)",
    )
    verify_log_parser.add_argument(
        "--skip-signatures",
        action="store_true",
        help="Skip signature verification (only verify chain integrity)",
    )

    # canonicalize command
    canonicalize_parser = subparsers.add_parser(
        "canonicalize",
        help="Output canonical JSON form of artifact",
    )
    canonicalize_parser.add_argument(
        "file",
        type=_path_value,
        help="Artifact JSON file to canonicalize",
    )

    # key-info command
    key_info_parser = subparsers.add_parser(
        "key-info",
        help="Display public key information",
    )
    key_info_parser.add_argument(
        "--public-key",
        type=_input_path,
        required=True,
        help="Path to public key file (PEM or base64)",
    )

    # emit-receipt command
    emit_receipt_parser = subparsers.add_parser(
        "emit-receipt",
        help="Generate verification receipt (archivable proof of verification)",
    )
    emit_receipt_parser.add_argument(
        "--artifact",
        type=_path_value,
        help="Path to artifact JSON file",
    )
    emit_receipt_parser.add_argument(
        "--manifest",
        type=_path_value,
        help="Path to manifest JSON file (for bundle verification)",
    )
    emit_receipt_parser.add_argument(
        "--signature",
        type=_path_value,
        help="Path to signature file (base64 encoded)",
    )
    emit_receipt_parser.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to public key file (PEM or base64)",
    )
    emit_receipt_parser.add_argument(
        "--out",
        type=_path_value,
        help="Output file for receipt JSON (default: stdout)",
    )
    emit_receipt_parser.add_argument(
        "--allow-hash-only",
        action="store_true",
        help="Allow PASS result for hash-only verification (no signature)",
    )

    # vectors command
    vectors_parser = subparsers.add_parser(
        "vectors",
        help="Golden vector operations",
    )
    vectors_sub = vectors_parser.add_subparsers(dest="vectors_command")

    vectors_verify = vectors_sub.add_parser(
        "verify",
        help="Verify golden test vectors (self-test)",
    )
    vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help="Path to vectors directory (default: bundled)",
    )

    # manifest command
    manifest_parser = subparsers.add_parser(
        "manifest",
        help="Manifest operations",
    )
    manifest_sub = manifest_parser.add_subparsers(dest="manifest_command")

    # manifest hash
    manifest_hash = manifest_sub.add_parser(
        "hash",
        help="Compute canonical SHA-256 hash of manifest",
    )
    manifest_hash.add_argument(
        "file",
        type=_path_value,
        help="Manifest JSON file",
    )

    # manifest verify
    manifest_verify = manifest_sub.add_parser(
        "verify",
        help="Verify manifest structure and optionally hash",
    )
    manifest_verify.add_argument(
        "file",
        type=_path_value,
        help="Manifest JSON file",
    )
    manifest_verify.add_argument(
        "--expected-hash",
        help="Expected SHA-256 hash to verify against",
    )
    manifest_verify.add_argument(
        "--spec-id",
        help="Override spec_id detection (e.g., proof-manifest)",
    )
    manifest_verify.add_argument(
        "--schema-version",
        help="Override schema version (e.g., 1.0.0)",
    )
    manifest_verify.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help=(
            "Exit 0 when the structure checks pass although no signature and no "
            "--expected-hash was checked. The verdict still names not_authenticated."
        ),
    )

    # bundle command
    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Bundle operations",
    )
    bundle_sub = bundle_parser.add_subparsers(dest="bundle_command")

    bundle_verify = bundle_sub.add_parser(
        "verify",
        help=(
            "Check proof bundle ZIP integrity (hashes, listed and unlisted files). "
            "No signature is verified, so the result is never authenticated."
        ),
    )
    bundle_verify.add_argument(
        "file",
        type=_path_value,
        help="Bundle ZIP file",
    )
    bundle_verify.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help=(
            "Exit 0 for a bundle that passes every integrity check even though no "
            "signature was verified. The verdict still reports it as NOT authenticated."
        ),
    )
    bundle_verify.add_argument(
        "--max-uncompressed-bytes",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Refuse an archive larger than N bytes, or whose entries declare more than "
            "N bytes in total uncompressed (default 1073741824, which is 1 GiB)."
        ),
    )
    bundle_verify.add_argument(
        "--extract-to",
        type=str,
        default=None,
        metavar="DIR",
        help=(
            "When the run passes in full (exit 0; for a bundle, which carries no "
            "signature, that needs --allow-unauthenticated), create DIR and write into it "
            "exactly the file bytes that were checked (regular files and folders only, "
            "modes 0644 and 0755 less the umask). DIR must not exist; the folder that "
            "holds it is found as mkdir would find it, symbolic links included. On any "
            "other result nothing is left behind. Once every file is checked the files "
            "stay, even if the result then cannot be printed (for example a closed pipe)."
        ),
    )

    # anchor command
    anchor_parser = subparsers.add_parser(
        "anchor",
        help="Anchor payload operations",
    )
    anchor_sub = anchor_parser.add_subparsers(dest="anchor_command")

    # anchor vectors verify
    anchor_vectors = anchor_sub.add_parser(
        "vectors",
        help="Anchor vector operations",
    )
    anchor_vectors_sub = anchor_vectors.add_subparsers(dest="anchor_vectors_command")

    anchor_vectors_verify = anchor_vectors_sub.add_parser(
        "verify",
        help="Verify anchor golden test vectors",
    )
    anchor_vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help="Path to anchor vectors directory (default: bundled)",
    )

    # anchor hash
    anchor_hash = anchor_sub.add_parser(
        "hash",
        help="Compute canonical SHA-256 hash of anchor payload",
    )
    anchor_hash.add_argument(
        "file",
        type=_path_value,
        help="Anchor payload JSON file",
    )

    # anchor verify
    anchor_verify = anchor_sub.add_parser(
        "verify",
        help="Verify anchor payload structure and optionally hash",
    )
    anchor_verify.add_argument(
        "file",
        type=_path_value,
        help="Anchor payload JSON file",
    )
    anchor_verify.add_argument(
        "--expected",
        help="Expected SHA-256 hash to verify against",
    )
    anchor_verify.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help=(
            "Exit 0 when the structure checks pass although no signature and no "
            "--expected was checked. The verdict still names not_authenticated."
        ),
    )

    # receipt command
    receipt_parser = subparsers.add_parser(
        "receipt",
        help="Anchor receipt operations",
    )
    receipt_sub = receipt_parser.add_subparsers(dest="receipt_command")

    # receipt vectors verify
    receipt_vectors = receipt_sub.add_parser(
        "vectors",
        help="Receipt vector operations",
    )
    receipt_vectors_sub = receipt_vectors.add_subparsers(dest="receipt_vectors_command")

    receipt_vectors_verify = receipt_vectors_sub.add_parser(
        "verify",
        help="Verify receipt golden test vectors",
    )
    receipt_vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help="Path to receipt vectors directory (default: bundled)",
    )

    # receipt hash
    receipt_hash = receipt_sub.add_parser(
        "hash",
        help="Compute canonical SHA-256 hash of anchor receipt",
    )
    receipt_hash.add_argument(
        "file",
        type=_path_value,
        help="Anchor receipt JSON file",
    )

    # receipt verify
    receipt_verify = receipt_sub.add_parser(
        "verify",
        help="Verify anchor receipt structure and optionally hash",
    )
    receipt_verify.add_argument(
        "file",
        type=_path_value,
        help="Anchor receipt JSON file",
    )
    receipt_verify.add_argument(
        "--expected",
        help="Expected SHA-256 hash to verify against",
    )

    # certify command
    certify_parser = subparsers.add_parser(
        "certify",
        help="Certification operations",
    )
    certify_sub = certify_parser.add_subparsers(dest="certify_command")

    # certify scaffold
    certify_scaffold = certify_sub.add_parser(
        "scaffold",
        help="Generate certification bundle scaffold for a tier",
    )
    certify_scaffold.add_argument(
        "--tier",
        required=True,
        choices=["basic", "enterprise", "regulated"],
        help="Certification tier",
    )
    certify_scaffold.add_argument(
        "--name",
        required=True,
        help="Platform/integration name",
    )
    certify_scaffold.add_argument(
        "--version",
        required=True,
        dest="platform_version",
        help="Platform/integration version (semver)",
    )
    certify_scaffold.add_argument(
        "--out",
        type=_path_value,
        default=Path("./certification_bundle"),
        help="Output directory (default: ./certification_bundle)",
    )
    certify_scaffold.add_argument(
        "--vendor-id",
        help="Optional vendor UUID",
    )
    certify_scaffold.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing output directory",
    )

    # certify check
    certify_check = certify_sub.add_parser(
        "check",
        help=("Check a certification bundle's artifacts for a tier (requirements are not tested)"),
    )
    certify_check.add_argument(
        "--tier",
        required=True,
        choices=["basic", "enterprise", "regulated"],
        help="Certification tier to check against",
    )
    certify_check.add_argument(
        "--bundle",
        type=_path_value,
        required=True,
        help="Path to certification bundle directory",
    )
    certify_check.add_argument(
        "--allow-unverified-requirements",
        action="store_true",
        help=(
            "Exit 0 when every artifact check passes. Requirements are still "
            "reported as present but not verified, never as met."
        ),
    )

    # certify attest
    certify_attest = certify_sub.add_parser(
        "attest",
        help="Write a draft certification attestation for a bundle",
        description=(
            "Write a draft certification attestation for a bundle. This tool does "
            "not test requirements, so the draft lists every requirement as missing "
            "and has no verified_by.node_verifier_commit; certify verify reports it "
            "FAILED until the issuer completes and signs it."
        ),
    )
    certify_attest.add_argument(
        "--tier",
        required=True,
        choices=list(ATTESTABLE_TIERS),
        help=(
            "Certification tier. Wire Spec v1.0 section 2.6 defines attestations for "
            "the enterprise tier only, so basic and regulated are not offered"
        ),
    )
    certify_attest.add_argument(
        "--bundle",
        type=_path_value,
        required=True,
        help="Path to certification bundle directory",
    )
    certify_attest.add_argument(
        "--out",
        type=_path_value,
        required=True,
        help="Output path for attestation JSON",
    )
    certify_attest.add_argument(
        "--issued-at",
        required=True,
        help="ISO8601 timestamp for attestation (e.g., 2026-03-01T00:00:00Z)",
    )
    certify_attest.add_argument(
        "--integration-name",
        required=True,
        help="Integration identifier",
    )
    certify_attest.add_argument(
        "--integration-version",
        required=True,
        help="Integration version",
    )
    certify_attest.add_argument(
        "--vendor-id",
        help="Optional vendor UUID",
    )
    certify_attest.add_argument(
        "--proof-surface-url",
        default="https://specora.ai/proof",
        help="URL to proof surface (default: https://specora.ai/proof)",
    )

    # certify vectors verify
    certify_vectors = certify_sub.add_parser(
        "vectors",
        help="Certification vector operations",
    )
    certify_vectors_sub = certify_vectors.add_subparsers(dest="certify_vectors_command")

    certify_vectors_verify = certify_vectors_sub.add_parser(
        "verify",
        help="Verify certification golden test vectors",
    )
    certify_vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help="Path to certification vectors directory (default: bundled)",
    )

    # certify hash
    certify_hash = certify_sub.add_parser(
        "hash",
        help="Compute canonical SHA-256 hash of certification attestation",
    )
    certify_hash.add_argument(
        "file",
        type=_path_value,
        help="Certification attestation JSON file",
    )

    # certify verify (attestation validation)
    certify_verify = certify_sub.add_parser(
        "verify",
        help="Verify certification attestation structure and optionally hash",
    )
    certify_verify.add_argument(
        "file",
        type=_path_value,
        help="Certification attestation JSON file",
    )
    certify_verify.add_argument(
        "--expected",
        help="Expected SHA-256 hash to verify against",
    )
    certify_verify.add_argument(
        "--bundle",
        type=_path_value,
        help=(
            "Certification bundle directory. Each evidence hash in the attestation "
            "is recomputed from the bundle's files and compared. Without it the "
            "verdict is VERIFIED_LIMITED: only the attestation's own fields are checked."
        ),
    )
    certify_verify.add_argument(
        "--signature",
        type=_path_value,
        help=(
            "Detached base64 Ed25519 signature over the attestation's canonical "
            "SHA-256 hash (the signed artifact layout of wire spec section 2.8). "
            "Requires --public-key. Without a checked signature the verdict is at "
            "most VERIFIED_LIMITED: nothing shows who issued the attestation."
        ),
    )
    certify_verify.add_argument(
        "--public-key",
        type=_input_path,
        help="Ed25519 public key (PEM, raw or base64) of the attestation's issuer.",
    )

    # verify-external-anchor command
    verify_external_anchor_parser = subparsers.add_parser(
        "verify-external-anchor",
        help="Verify external transparency anchor",
    )
    verify_external_anchor_parser.add_argument(
        "file",
        type=_path_value,
        help="External anchor JSON file",
    )
    verify_external_anchor_parser.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to public key file for signature verification (optional)",
    )
    verify_external_anchor_parser.add_argument(
        "--skip-signature",
        action="store_true",
        help="Skip signature verification",
    )

    # verify-external-anchor-chain command
    verify_external_chain_parser = subparsers.add_parser(
        "verify-external-anchor-chain",
        help="Verify chain of external transparency anchors",
    )
    verify_external_chain_parser.add_argument(
        "directory",
        type=_path_value,
        help="Directory containing external anchor JSON files",
    )
    verify_external_chain_parser.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to public key file for signature verification (optional)",
    )
    verify_external_chain_parser.add_argument(
        "--skip-signatures",
        action="store_true",
        help="Skip signature verification",
    )

    # =========================================================================
    # mirror command group (multi-surface mirror verification)
    # =========================================================================
    mirror_parser = subparsers.add_parser(
        "mirror",
        help="Multi-surface mirror verification",
    )
    mirror_sub = mirror_parser.add_subparsers(
        dest="mirror_command",
        help="Mirror verification commands",
    )

    # mirror verify-latest
    mirror_verify_latest = mirror_sub.add_parser(
        "verify-latest",
        help="Verify latest anchor across multiple surfaces",
    )
    mirror_verify_latest.add_argument(
        "--github-repo",
        type=str,
        help="GitHub repository in owner/repo format",
    )
    mirror_verify_latest.add_argument(
        "--s3-url",
        type=str,
        help="S3 public URL to latest anchor.json",
    )
    mirror_verify_latest.add_argument(
        "--dns-fqdn",
        type=str,
        help="DNS FQDN for TXT record (e.g., _specora-anchor.example.com)",
    )
    mirror_verify_latest.add_argument(
        "--quorum",
        type=int,
        default=2,
        help="Minimum number of agreeing sources required (default: 2)",
    )
    mirror_verify_latest.add_argument(
        "--public-key",
        type=_input_path,
        help=(
            "Ed25519 public key (PEM or base64). Each published anchor's hash and "
            "signature are verified with it. Without it the result is "
            "VERIFIED_LIMITED: sources are compared but nothing is authenticated."
        ),
    )
    mirror_verify_latest.add_argument(
        "--skip-signatures",
        action="store_true",
        help=(
            "Accept that no anchor signature is checked. The verdict still says "
            "VERIFIED_LIMITED, but a passing comparison exits 0. Cannot be "
            "combined with --public-key."
        ),
    )
    mirror_verify_latest.add_argument(
        "--emit-receipt",
        type=_path_value,
        help="Output path for verification receipt JSON",
    )
    mirror_verify_latest.add_argument(
        "--offline",
        action="store_true",
        help="Offline mode: use local files instead of fetching",
    )
    mirror_verify_latest.add_argument(
        "--local-github",
        type=_path_value,
        help="Local path to GitHub anchor.json (for --offline mode)",
    )
    mirror_verify_latest.add_argument(
        "--local-s3",
        type=_path_value,
        help="Local path to S3 anchor.json (for --offline mode)",
    )
    mirror_verify_latest.add_argument(
        "--local-dns",
        type=_path_value,
        help="Local path to DNS TXT value file (for --offline mode)",
    )

    # mirror verify-anchors
    mirror_verify_anchors = mirror_sub.add_parser(
        "verify-anchors",
        help="Verify anchor history across surfaces",
    )
    mirror_verify_anchors.add_argument(
        "--since",
        type=str,
        required=True,
        help="Start date (ISO8601 or YYYY-MM-DD)",
    )
    mirror_verify_anchors.add_argument(
        "--github-repo",
        type=str,
        help="GitHub repository in owner/repo format",
    )
    mirror_verify_anchors.add_argument(
        "--s3-prefix",
        type=str,
        help="S3 prefix URL for anchor history",
    )
    mirror_verify_anchors.add_argument(
        "--quorum",
        type=int,
        default=2,
        help="Minimum number of agreeing sources required (default: 2)",
    )
    mirror_verify_anchors.add_argument(
        "--public-key",
        type=_input_path,
        help=(
            "Ed25519 public key (PEM or base64). Each published anchor's hash and "
            "signature are verified with it. Without it the result is "
            "VERIFIED_LIMITED: sources are compared but nothing is authenticated."
        ),
    )
    mirror_verify_anchors.add_argument(
        "--skip-signatures",
        action="store_true",
        help=(
            "Accept that no anchor signature is checked. The verdict still says "
            "VERIFIED_LIMITED, but a passing comparison exits 0. Cannot be "
            "combined with --public-key."
        ),
    )
    mirror_verify_anchors.add_argument(
        "--emit-receipt",
        type=_path_value,
        help="Output path for verification receipt JSON",
    )
    mirror_verify_anchors.add_argument(
        "--offline",
        action="store_true",
        help="Offline mode: use local directories instead of fetching",
    )
    mirror_verify_anchors.add_argument(
        "--local-github-dir",
        type=_path_value,
        help="Local directory containing GitHub anchor JSON files (for --offline mode)",
    )
    mirror_verify_anchors.add_argument(
        "--local-s3-dir",
        type=_path_value,
        help="Local directory containing S3 anchor JSON files (for --offline mode)",
    )

    # =========================================================================
    # witness command group (multi-organization mirror witnesses)
    # =========================================================================
    witness_parser = subparsers.add_parser(
        "witness",
        help="Multi-organization witness verification",
    )
    witness_sub = witness_parser.add_subparsers(
        dest="witness_command",
        help="Witness verification commands",
    )

    # witness verify <statement.json>
    witness_verify = witness_sub.add_parser(
        "verify",
        help="Verify a single witness statement",
    )
    witness_verify.add_argument(
        "statement",
        type=_path_value,
        help="Path to witness statement JSON file",
    )
    witness_verify.add_argument(
        "--anchor",
        type=_path_value,
        help="Path to anchor JSON file for hash comparison",
    )
    witness_verify.add_argument(
        "--registry",
        type=_input_path,
        help="Path to witness registry JSON file",
    )
    witness_verify.add_argument(
        "--dangerously-skip-signature",
        action="store_true",
        dest="skip_signature",
        help="Skip signature verification (DANGEROUS: disables cryptographic verification)",
    )
    _add_expect_registry_sha256(witness_verify)

    # witness verify-network
    witness_verify_network = witness_sub.add_parser(
        "verify-network",
        help="Verify multiple witnesses achieve quorum",
    )
    witness_verify_network.add_argument(
        "--statements-dir",
        type=_path_value,
        required=True,
        help="Directory containing witness statement JSON files",
    )
    witness_verify_network.add_argument(
        "--registry",
        type=_input_path,
        required=True,
        help="Path to witness registry JSON file",
    )
    witness_verify_network.add_argument(
        "--min-witnesses",
        type=int,
        default=2,
        help="Minimum number of agreeing witnesses required (default: 2)",
    )
    witness_verify_network.add_argument(
        "--anchor",
        type=_path_value,
        help="Path to anchor JSON file for hash comparison",
    )
    witness_verify_network.add_argument(
        "--emit-receipt",
        type=_path_value,
        help="Output path for verification receipt JSON",
    )
    witness_verify_network.add_argument(
        "--dangerously-skip-signature",
        action="store_true",
        dest="skip_signature",
        help="Skip signature verification (DANGEROUS: disables cryptographic verification)",
    )
    _add_expect_registry_sha256(witness_verify_network)

    # witness registry-info
    witness_registry_info = witness_sub.add_parser(
        "registry-info",
        help="Display witness registry information",
    )
    witness_registry_info.add_argument(
        "--registry",
        type=_input_path,
        required=True,
        help="Path to witness registry JSON file",
    )

    # -------------------------------------------------------------------------
    # Registry Snapshot Commands
    # -------------------------------------------------------------------------

    registry_parser = subparsers.add_parser(
        "registry",
        help="Registry snapshot verification",
    )
    registry_sub = registry_parser.add_subparsers(
        dest="registry_command",
        help="Registry verification commands",
    )

    # registry verify <snapshot.json>
    registry_verify = registry_sub.add_parser(
        "verify",
        help="Verify a single registry snapshot",
    )
    registry_verify.add_argument(
        "snapshot",
        type=_path_value,
        help="Path to registry snapshot JSON file",
    )
    registry_verify.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to registry signing public key (PEM or base64 file)",
    )
    registry_verify.add_argument(
        "--key-format",
        choices=["pem", "base64"],
        default="pem",
        help="Public key format (default: pem)",
    )
    registry_verify.add_argument(
        "--dangerously-skip-signature",
        action="store_true",
        dest="skip_signature",
        help="Skip signature verification (DANGEROUS: disables cryptographic verification)",
    )
    registry_verify.add_argument(
        "--emit-receipt",
        type=_path_value,
        help="Output path for verification receipt JSON",
    )

    # registry verify-chain <directory>
    registry_verify_chain = registry_sub.add_parser(
        "verify-chain",
        help="Verify a chain of registry snapshots",
    )
    registry_verify_chain.add_argument(
        "snapshots_dir",
        type=_path_value,
        help="Directory containing registry snapshot JSON files",
    )
    registry_verify_chain.add_argument(
        "--public-key",
        type=_input_path,
        help="Path to registry signing public key (PEM or base64 file)",
    )
    registry_verify_chain.add_argument(
        "--key-format",
        choices=["pem", "base64"],
        default="pem",
        help="Public key format (default: pem)",
    )
    registry_verify_chain.add_argument(
        "--dangerously-skip-signature",
        action="store_true",
        dest="skip_signature",
        help="Skip signature verification (DANGEROUS: disables cryptographic verification)",
    )
    registry_verify_chain.add_argument(
        "--emit-receipt",
        type=_path_value,
        help="Output path for verification receipt JSON",
    )

    # registry info <snapshot.json>
    registry_info = registry_sub.add_parser(
        "info",
        help="Display registry snapshot information",
    )
    registry_info.add_argument(
        "snapshot",
        type=_path_value,
        help="Path to registry snapshot JSON file",
    )

    # -------------------------------------------------------------------------
    # STP commands
    # -------------------------------------------------------------------------

    stp_parser = subparsers.add_parser(
        "stp",
        help="Specora Trust Protocol operations",
    )
    stp_sub = stp_parser.add_subparsers(
        dest="stp_command",
        help="STP commands",
    )

    # stp init
    stp_init = stp_sub.add_parser(
        "init",
        help="Initialize STP integration scaffold",
    )
    stp_init.add_argument(
        "--runtime",
        choices=STP_RUNTIME_TYPES,
        default="custom",
        help="Target runtime environment (default: custom)",
    )
    stp_init.add_argument(
        "--org-id",
        help="Organization UUID (generates placeholder if omitted)",
    )
    stp_init.add_argument(
        "--out",
        type=_path_value,
        default=Path("./.specora-stp"),
        help="Output directory (default: ./.specora-stp)",
    )
    stp_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing directory",
    )

    # stp verify <file>
    stp_verify = stp_sub.add_parser(
        "verify",
        help="Verify STP message against protocol schema",
    )
    stp_verify.add_argument(
        "file",
        type=_path_value,
        help="STP message JSON file",
    )
    stp_verify.add_argument(
        "--schema",
        help="Expected message type (auto-detected if omitted)",
    )
    stp_verify.add_argument(
        "--strict",
        action="store_true",
        help="Fail on warnings (protocol version mismatch, etc.)",
    )
    stp_verify.add_argument(
        "--check-seal",
        action="store_true",
        help="Verify seal integrity against --expected-seal (required with this flag)",
    )
    stp_verify.add_argument(
        "--expected-seal",
        help="Expected seal hash to verify against (implies --check-seal)",
    )
    stp_verify.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help=(
            "Exit 0 when the structure checks pass although no signature and no "
            "--expected-seal was checked. The verdict still names not_authenticated."
        ),
    )

    # stp simulate <file>
    stp_simulate = stp_sub.add_parser(
        "simulate",
        help="Simulate STP governance decision locally",
    )
    stp_simulate.add_argument(
        "file",
        type=_path_value,
        help="STP execution.authorize request JSON file",
    )
    stp_simulate.add_argument(
        "--policy",
        type=_path_value,
        help="Policy JSON file (default: .specora-stp/policy.json)",
    )
    stp_simulate.add_argument(
        "--trust-score",
        type=float,
        default=50.0,
        help="Assumed trust score 0-100 (default: 50.0)",
    )

    # stp inspect <file>
    stp_inspect = stp_sub.add_parser(
        "inspect",
        help="Inspect STP artifact details",
    )
    stp_inspect.add_argument(
        "file",
        type=_path_value,
        help="STP artifact JSON file",
    )
    stp_inspect.add_argument(
        "--show-seal",
        action="store_true",
        help="Show computed seal hash",
    )
    stp_inspect.add_argument(
        "--show-chain",
        action="store_true",
        help="Show chain position info",
    )
    stp_inspect.add_argument(
        "--show-canonical",
        action="store_true",
        help="Output canonical JSON form",
    )

    # stp vectors verify
    stp_vectors = stp_sub.add_parser(
        "vectors",
        help="STP vector operations",
    )
    stp_vectors_sub = stp_vectors.add_subparsers(dest="stp_vectors_command")

    stp_vectors_verify = stp_vectors_sub.add_parser(
        "verify",
        help="Verify STP golden test vectors",
    )
    stp_vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help=(
            "Path to a directory of STP vectors. This release ships none, so "
            "without this option the command reports that nothing was verified."
        ),
    )

    # stp hash <file>
    stp_hash = stp_sub.add_parser(
        "hash",
        help="Compute canonical SHA-256 hash of STP artifact",
    )
    stp_hash.add_argument(
        "file",
        type=_path_value,
        help="STP artifact JSON file",
    )

    # stp certify subcommands
    stp_certify = stp_sub.add_parser(
        "certify",
        help="STP certification operations",
    )
    stp_certify_sub = stp_certify.add_subparsers(dest="stp_certify_command")

    # stp certify scaffold
    stp_certify_scaffold = stp_certify_sub.add_parser(
        "scaffold",
        help="Generate STP certification bundle scaffold",
    )
    stp_certify_scaffold.add_argument(
        "--tier",
        required=True,
        choices=["compatible", "governed", "enterprise"],
        help="Certification tier",
    )
    stp_certify_scaffold.add_argument(
        "--adapter-name",
        required=True,
        help="Adapter/integration name being certified",
    )
    stp_certify_scaffold.add_argument(
        "--adapter-version",
        default="1.0.0",
        help="Adapter version (default: 1.0.0)",
    )
    stp_certify_scaffold.add_argument(
        "--vendor-name",
        default="",
        help="Vendor/organization name",
    )
    stp_certify_scaffold.add_argument(
        "--out",
        type=_path_value,
        default=Path("./stp-certification-bundle"),
        help="Output directory (default: ./stp-certification-bundle)",
    )
    stp_certify_scaffold.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing directory",
    )

    # stp certify check
    stp_certify_check = stp_certify_sub.add_parser(
        "check",
        help=(
            "Check an STP certification bundle's artifacts for a tier (requirements are not tested)"
        ),
    )
    stp_certify_check.add_argument(
        "--tier",
        required=True,
        choices=["compatible", "governed", "enterprise"],
        help="Certification tier to check against",
    )
    stp_certify_check.add_argument(
        "--bundle",
        type=_path_value,
        required=True,
        help="Path to certification bundle directory",
    )
    stp_certify_check.add_argument(
        "--allow-unverified-requirements",
        action="store_true",
        help=(
            "Exit 0 when every artifact check passes. Requirements are still "
            "reported as present but not verified, never as met."
        ),
    )

    # stp certify attest
    stp_certify_attest = stp_certify_sub.add_parser(
        "attest",
        help="Generate STP certification attestation for a bundle",
    )
    stp_certify_attest.add_argument(
        "--tier",
        required=True,
        choices=["compatible", "governed", "enterprise"],
        help="Certification tier",
    )
    stp_certify_attest.add_argument(
        "--bundle",
        type=_path_value,
        required=True,
        help="Path to certification bundle directory",
    )
    stp_certify_attest.add_argument(
        "--out",
        type=_path_value,
        required=True,
        help="Output path for attestation JSON",
    )
    stp_certify_attest.add_argument(
        "--issued-at",
        required=True,
        help="ISO8601 timestamp for attestation (e.g., 2026-03-01T00:00:00Z)",
    )

    # stp certify vectors verify
    stp_certify_vectors = stp_certify_sub.add_parser(
        "vectors",
        help="STP certification vector operations",
    )
    stp_certify_vectors_sub = stp_certify_vectors.add_subparsers(dest="stp_certify_vectors_command")
    stp_certify_vectors_verify = stp_certify_vectors_sub.add_parser(
        "verify",
        help="Verify STP certification golden test vectors",
    )
    stp_certify_vectors_verify.add_argument(
        "--vectors-dir",
        type=_path_value,
        help="Path to STP certification vectors directory (default: bundled)",
    )

    # stp certify verify
    stp_certify_verify = stp_certify_sub.add_parser(
        "verify",
        help="Verify STP certification attestation",
    )
    stp_certify_verify.add_argument(
        "file",
        type=_path_value,
        help="STP certification attestation JSON file",
    )
    stp_certify_verify.add_argument(
        "--expected",
        help="Expected SHA-256 hash to verify against",
    )

    # read command — provider audit-log readers
    read_parser = subparsers.add_parser(
        "read",
        help="Ingest a provider audit-log export and emit a Specora evidence bundle payload",
    )
    read_sub = read_parser.add_subparsers(dest="read_command")

    read_anthropic = read_sub.add_parser(
        "anthropic",
        help="[preview] Read an Anthropic Compliance API export (JSON Lines, or an "
        "Activity Feed page)",
    )
    read_anthropic.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help="Path to the export: signed decision records as JSON Lines, or Activity "
        "Feed entries as JSON Lines or as the response page ({'data': [...]})",
    )
    read_anthropic.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to associate with the emitted bundle payload",
    )
    read_anthropic.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=(
            "Optional Ed25519 public key (raw 32 bytes or 64-char hex) "
            "to verify upstream signatures"
        ),
    )
    read_anthropic.add_argument(
        "--schema-version",
        default=None,
        help="Override the expected upstream schema version (default: per-record declared version)",
    )
    read_anthropic.add_argument(
        "--non-strict",
        action="store_true",
        help="Drop malformed records with warnings instead of failing the read",
    )
    read_anthropic.add_argument(
        "--out",
        type=_path_value,
        default=None,
        help="Write the canonical bundle payload JSON to this path (default: stdout)",
    )

    read_azure_cl = read_sub.add_parser(
        "azure-cl",
        help="[preview] Read Azure Confidential Ledger entries with their receipts",
    )
    read_azure_cl.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help="Path to an Azure Confidential Ledger JSON export ({'entries': [...]})",
    )
    read_azure_cl.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to associate with the emitted bundle payload",
    )
    read_azure_cl.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=(
            "Refused (exit 3): Azure Confidential Ledger receipts are "
            "consortium-signed (ECDSA P-384), not ed25519, so there is no key to "
            "check. The full inclusion proof is preserved in the bundle."
        ),
    )
    read_azure_cl.add_argument(
        "--schema-version",
        default=None,
        help="Override the reader-side Azure-CL schema version (default: 1.0)",
    )
    read_azure_cl.add_argument(
        "--non-strict",
        action="store_true",
        help="Drop malformed entries with warnings instead of failing the read",
    )
    read_azure_cl.add_argument(
        "--out",
        type=_path_value,
        default=None,
        help="Write the canonical bundle payload JSON to this path (default: stdout)",
    )

    read_cloudtrail = read_sub.add_parser(
        "cloudtrail",
        help="[preview] Read an AWS CloudTrail JSON export (Bedrock events)",
    )
    read_cloudtrail.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help="Path to a CloudTrail JSON export ({'Records': [...]})",
    )
    read_cloudtrail.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to associate with the emitted bundle payload",
    )
    read_cloudtrail.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=(
            "Refused (exit 3): CloudTrail has no per-event signatures; integrity "
            "is anchored at the log file validation level (aws cloudtrail "
            "validate-logs)."
        ),
    )
    read_cloudtrail.add_argument(
        "--schema-version",
        default=None,
        help="Override the expected CloudTrail eventVersion (default: per-record)",
    )
    read_cloudtrail.add_argument(
        "--non-strict",
        action="store_true",
        help=(
            "Leave out malformed events with warnings instead of failing. Events "
            "this reader does not map are counted by reason with and without this flag."
        ),
    )
    read_cloudtrail.add_argument(
        "--out",
        type=_path_value,
        default=None,
        help="Write the canonical bundle payload JSON to this path (default: stdout)",
    )

    read_openai = read_sub.add_parser(
        "openai",
        help="[preview] Read OpenAI decision events or an organization audit log page",
    )
    read_openai.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help=(
            "Path to a file of decision events or audit log entries "
            "({'object': 'list', 'data': [...]}, a bare JSON array, "
            "or JSONL)"
        ),
    )
    read_openai.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to associate with the emitted bundle payload",
    )
    read_openai.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=("Refused (exit 3): an OpenAI event carries no signature of its own."),
    )
    read_openai.add_argument(
        "--schema-version",
        default=None,
        help=(
            "Override the reader-side OpenAI schema version (default: openai-compliance-v1-preview)"
        ),
    )
    read_openai.add_argument(
        "--non-strict",
        action="store_true",
        help="Drop malformed events with warnings instead of failing the read",
    )
    read_openai.add_argument(
        "--out",
        type=_path_value,
        default=None,
        help="Write the canonical bundle payload JSON to this path (default: stdout)",
    )

    read_langsmith = read_sub.add_parser(
        "langsmith",
        help="[preview] Read LangSmith runs",
    )
    read_langsmith.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help=("Path to a file with LangSmith runs ({'runs': [...]}, a bare JSON array, or JSONL)"),
    )
    read_langsmith.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to associate with the emitted bundle payload",
    )
    read_langsmith.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=("Refused (exit 3): a LangSmith run carries no signature of its own."),
    )
    read_langsmith.add_argument(
        "--schema-version",
        default=None,
        help=("Override the reader-side LangSmith schema version (default: langsmith-fleet-v1)"),
    )
    read_langsmith.add_argument(
        "--non-strict",
        action="store_true",
        help="Drop malformed traces with warnings instead of failing the read",
    )
    read_langsmith.add_argument(
        "--out",
        type=_path_value,
        default=None,
        help="Write the canonical bundle payload JSON to this path (default: stdout)",
    )

    # Every reader refuses a zero-record export unless the caller opts in.
    for reader_parser in read_sub.choices.values():
        reader_parser.add_argument(
            "--allow-empty",
            action="store_true",
            help=(
                "Emit a bundle even when the export contains zero records "
                "(default: refuse with NO_EVIDENCE, exit 2)"
            ),
        )

    # run command (end-to-end out-of-band flow)
    # Note: `_dispatch_read` stays read-only. `run` is deliberately a
    # separate code path that composes reader + signer + on-disk bundle
    # writer. Keeping the two separated means `read` continues to do one
    # thing (print canonical JSON to stdout or --out) and `run` owns the
    # full e2e pipeline — no silent mode-switch on an existing command.
    run_parser = subparsers.add_parser(
        "run",
        help="Run the end-to-end out-of-band verification pipeline",
        description=(
            "Read a provider audit-log export, normalize it to a canonical "
            "Specora evidence bundle, sign it with an Ed25519 key, and write "
            "a verifiable bundle directory. The output can be fed directly "
            "into 'specora-verify verify'."
        ),
    )
    run_parser.add_argument(
        "--provider",
        required=True,
        help="Provider name (e.g. anthropic, cloudtrail, azure-cl)",
    )
    run_parser.add_argument(
        "--input",
        required=True,
        type=_path_value,
        help="Path to the provider audit-log export",
    )
    run_parser.add_argument(
        "--key-id",
        required=True,
        help="Specora signing key ID to record in the bundle metadata",
    )
    run_parser.add_argument(
        "--private-key",
        required=True,
        type=_path_value,
        help=(
            "Path to the Ed25519 private key used to sign the bundle "
            "(64-char hex, raw 32 bytes, or unencrypted PEM PKCS#8)"
        ),
    )
    run_parser.add_argument(
        "--out",
        required=True,
        type=_path_value,
        help="Output directory for the signed bundle (created if missing)",
    )
    run_parser.add_argument(
        "--public-key",
        type=_input_path,
        default=None,
        help=(
            "Optional upstream provider public key, used to verify per-record "
            "signatures. Only the anthropic provider uses it; for every other "
            "provider it is refused (exit 3)."
        ),
    )
    run_parser.add_argument(
        "--schema-version",
        default=None,
        help="Override the expected upstream schema version",
    )
    run_parser.add_argument(
        "--non-strict",
        action="store_true",
        help="Drop malformed records with warnings instead of failing the read",
    )
    run_parser.add_argument(
        "--allow-empty",
        action="store_true",
        help=(
            "Sign and write a bundle even when the export contains zero records "
            "(default: refuse with NO_EVIDENCE, exit 2)"
        ),
    )

    # agent-identity command — verify a Specora agent-identity certificate
    # against an issuer key. The default posture stays offline: pass the issuer
    # key with --issuer-key-hex or --issuer-key-file. --issuer-url is the one
    # explicit network opt-in, fetching the published root key the user names.
    agent_identity_parser = subparsers.add_parser(
        "agent-identity",
        help="Agent identity certificate operations",
    )
    agent_identity_sub = agent_identity_parser.add_subparsers(dest="agent_identity_command")
    aid_verify = agent_identity_sub.add_parser(
        "verify",
        help="Verify a Specora agent-identity certificate against an issuer key",
    )
    aid_verify.add_argument(
        "file",
        type=_path_value,
        help="Path to the agent-identity certificate JSON",
    )
    aid_verify.add_argument(
        "--issuer-key-hex",
        default=None,
        help="Issuer Ed25519 public key as 64 hex chars (offline)",
    )
    aid_verify.add_argument(
        "--issuer-key-file",
        type=_input_path,
        default=None,
        help="File containing the issuer public key as hex (offline)",
    )
    aid_verify.add_argument(
        "--issuer-url",
        default=None,
        help=(
            "URL of the published issuer root JSON to fetch the key from "
            "(e.g. https://api.specora.ai/.well-known/specora-demo-root.json). "
            "This is the only option that makes a network request."
        ),
    )

    # regulatory-export command: verify a regulatory compliance export's seal
    # and Ed25519 attestation. Offline only; the caller supplies the key.
    regulatory_export_parser = subparsers.add_parser(
        "regulatory-export",
        help="Regulatory compliance export operations",
    )
    regulatory_export_sub = regulatory_export_parser.add_subparsers(
        dest="regulatory_export_command"
    )
    rx_verify = regulatory_export_sub.add_parser(
        "verify",
        help=(
            "Verify a regulatory export's seal and Ed25519 attestation against a "
            "Specora governance public key (offline)"
        ),
    )
    rx_verify.add_argument(
        "file",
        type=_path_value,
        help=(
            "Saved JSON response of "
            "GET /api/v1/decision-accountability/regulatory-exports/{export_id}"
        ),
    )
    rx_verify.add_argument(
        "--public-key-file",
        type=_input_path,
        default=None,
        help="Governance public key file: PEM, base64 of the raw 32 bytes, or 64 hex characters",
    )
    rx_verify.add_argument(
        "--public-keys-json",
        type=_input_path,
        default=None,
        help=(
            "Saved JSON response of GET /api/v1/authority/public-keys; the key whose "
            "public_key_id is the export's attestation_key_id is used. A revoked key "
            "fails the export; a retired key limits the verdict (key_retired)."
        ),
    )

    # package command: check an evidence package. Offline only.
    package_parser = subparsers.add_parser(
        "package",
        help="Evidence package operations",
    )
    package_sub = package_parser.add_subparsers(dest="package_command")
    package_verify = package_sub.add_parser(
        "verify",
        help=(
            "Check an evidence package (format version 1) against the issuer's public key: "
            "files, hashes, records, counts, numbering and signature (offline)"
        ),
    )
    package_verify.add_argument(
        "file",
        type=_path_value,
        help="Evidence package .zip file",
    )
    package_verify.add_argument(
        "--public-key",
        type=_input_path,
        required=True,
        help=(
            "The issuer's Ed25519 public key file (PEM, base64 or 64 hex characters), "
            "obtained separately from the package"
        ),
    )
    package_verify.add_argument(
        "--key-id",
        required=True,
        metavar="ID",
        help="The key id that was given to you with that public key",
    )
    package_verify.add_argument(
        "--max-uncompressed-bytes",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Refuse an archive larger than N bytes, or whose entries declare more than "
            "N bytes in total uncompressed (default 1073741824, which is 1 GiB)."
        ),
    )

    # Commands that verify with a caller-supplied key accept a fingerprint pin.
    for key_parser in (
        verify_parser,
        verify_log_parser,
        emit_receipt_parser,
        verify_external_anchor_parser,
        verify_external_chain_parser,
        registry_verify,
        registry_verify_chain,
        mirror_verify_latest,
        mirror_verify_anchors,
        read_anthropic,
        read_azure_cl,
        read_cloudtrail,
        read_openai,
        read_langsmith,
        run_parser,
        package_verify,
    ):
        _add_expect_fingerprint(key_parser, "--public-key")
    _add_expect_fingerprint(aid_verify, "--issuer-key-hex, --issuer-key-file or --issuer-url")
    _add_expect_fingerprint(certify_verify, "--public-key")
    _add_expect_fingerprint(rx_verify, "--public-key-file or --public-keys-json")
    for anchor_parser in (
        verify_external_anchor_parser,
        verify_external_chain_parser,
        mirror_verify_latest,
        mirror_verify_anchors,
    ):
        _add_expect_anchor_key_id(anchor_parser)

    return parser


def _check_skip_signature_in_ci(
    args: argparse.Namespace, flag_name: str = "--dangerously-skip-signature"
) -> int | None:
    """Refuse any signature-skipping flag in CI mode.

    Covers --dangerously-skip-signature (registry, witness), --skip-signature
    (verify-external-anchor, which passes ``flag_name``) and --skip-signatures
    (verify-log, verify-external-anchor-chain, mirror).

    Returns:
        EXIT_ERROR if a skip flag is used in CI mode, None otherwise.
    """
    if not getattr(args, "ci", False):
        return None
    if getattr(args, "skip_signature", False):
        flag = flag_name
    elif getattr(args, "skip_signatures", False):
        flag = "--skip-signatures"
    else:
        return None
    print(
        format_error(
            f"{flag} cannot be used with --ci mode. "
            "CI pipelines must verify cryptographic signatures for institutional trust. "
            "If you need to skip signatures during development, run without --ci.",
            output_format=getattr(args, "format", "text"),
            code="SKIP_SIGNATURE_IN_CI",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


def _add_expect_fingerprint(subparser: argparse.ArgumentParser, key_option: str) -> None:
    """Add --expect-fingerprint to a command that takes a caller-supplied key."""
    subparser.add_argument(
        "--expect-fingerprint",
        metavar="SHA256",
        help=(
            f"Fail unless the key given with {key_option} has this SHA-256 "
            "fingerprint (64 hex characters). Without it the key is used as "
            "supplied and is not checked against any pinned trust anchor."
        ),
    )


def _path_value(value: str) -> Path:
    """argparse type for every path argument: an empty value is a usage error.

    ``Path("")`` is the current folder, so an empty value (for example a
    shell variable that came out empty) would silently scan or write there.
    """
    if not value:
        raise argparse.ArgumentTypeError("needs a path, got an empty value")
    return Path(value)


def _anchor_key_id_value(value: str) -> str:
    """argparse type for --expect-anchor-key-id: any non-empty label."""
    if not value.strip():
        raise argparse.ArgumentTypeError("needs a key id, got an empty value")
    return value


def _add_expect_anchor_key_id(subparser: argparse.ArgumentParser) -> None:
    """Add --expect-anchor-key-id to a command that checks external anchors."""
    subparser.add_argument(
        "--expect-anchor-key-id",
        metavar="KEY_ID",
        type=_anchor_key_id_value,
        help=(
            "Fail unless every anchor's anchor_key_id is exactly this value. "
            "anchor_key_id is a label that neither anchor_hash nor the signature "
            "covers, so it is not authenticated; this compares the label only."
        ),
    )


def _report_anchor_key_id(output: str, args: argparse.Namespace) -> str:
    """State in the command's own output what anchor fields are not checked.

    anchor_key_id is not authenticated, and chain_head_signature and
    chain_head_key_id are not checked at all.
    """
    from specora_verify.validators.external_anchor import ANCHOR_KEY_ID_NOTE, CHAIN_HEAD_NOTE

    expected = getattr(args, "expect_anchor_key_id", None)
    if args.format == "json":
        try:
            data = loads_strict(output)
        except ValueError:
            return output
        if not isinstance(data, dict):
            return output
        data["anchor_key_id_check"] = {
            "authenticated": False,
            "expected": expected,
            "note": ANCHOR_KEY_ID_NOTE,
        }
        data["chain_head_signature_check"] = {"checked": False, "note": CHAIN_HEAD_NOTE}
        indent = 2 if "\n" in output.strip() else None
        return json.dumps(data, indent=indent)
    if expected is None:
        line = (
            "Anchor key id:  NOT authenticated (a label outside anchor_hash and the "
            "signature; give --expect-anchor-key-id to compare it)"
        )
    else:
        line = (
            f"Anchor key id:  compared with --expect-anchor-key-id {expected!r}; "
            "still a label, NOT authenticated by the signature"
        )
    added = [
        line,
        "Chain head sig: NOT checked (chain_head_signature and chain_head_key_id are "
        "carried, but no key for them is defined)",
    ]
    lines = output.split("\n")
    if lines and lines[-1].startswith("====="):
        return "\n".join([*lines[:-1], *added, lines[-1]])
    return "\n".join([*lines, *added])


def _add_expect_registry_sha256(subparser: argparse.ArgumentParser) -> None:
    """Add --expect-registry-sha256 to a command that takes witness keys from --registry."""
    subparser.add_argument(
        "--expect-registry-sha256",
        metavar="SHA256",
        help=(
            "Fail unless the --registry file has this SHA-256 (64 hex characters). "
            "Whoever writes the registry chooses the witness keys, so without this "
            "pin a passing result is VERIFIED_LIMITED (key_not_pinned), exit 1."
        ),
    )


class _InputReportedError(Exception):
    """A key or registry file could not be read; the error is already printed."""

    def __init__(self, exit_code: int) -> None:
        super().__init__(exit_code)
        self.exit_code = exit_code


def _input_path(value: str) -> Path:
    """argparse type for a key or registry file: an empty value is a usage error."""
    if not value.strip():
        raise argparse.ArgumentTypeError("needs a file path, got an empty value")
    return Path(value)


# The most _read_input_once reads from one key or registry file; a larger
# file (or an endless pipe) is refused rather than read into memory.
MAX_KEY_OR_REGISTRY_BYTES = 4 << 20


def _read_input_once(
    args: argparse.Namespace, path: Path, option: str, *, code: str = "KEY_LOAD_ERROR"
) -> bytes | int:
    """Read a key or registry file exactly once and return its bytes.

    These bytes are the only copy of the file a run uses: the pin
    (--expect-fingerprint, --expect-registry-sha256) and the verification are
    both computed from them, so a file that returns different content on a
    second open (a pipe, a FIFO, a file being rewritten) cannot be hashed in
    one state and used in another. Every read of a key or registry file in
    this module goes through here.

    Returns the bytes, or exit code 3 (ERROR) when the file cannot be read or
    holds nothing but white space.
    """
    cache: dict[str, bytes] = args.__dict__.setdefault("_input_bytes", {})
    name = str(path)
    if name in cache:
        return cache[name]
    message = None
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_KEY_OR_REGISTRY_BYTES + 1)
    except FileNotFoundError:
        message, code = f"{option} file not found: {path}", "FILE_NOT_FOUND"
    except IsADirectoryError:
        message = f"{option} names a folder, not a file: {path}"
    except OSError as exc:
        message = f"Cannot read {option} file {path}: {exc.strerror or exc}"
    else:
        if len(data) > MAX_KEY_OR_REGISTRY_BYTES:
            message = (
                f"{option} file {path} is larger than "
                f"{MAX_KEY_OR_REGISTRY_BYTES // (1 << 20)} MiB, "
                "more than any key or registry file needs"
            )
            code = "USAGE_ERROR"
        elif data.strip():
            cache[name] = data
            return data
        else:
            message, code = f"{option} file {path} is empty", "USAGE_ERROR"
    print(
        format_error(
            f"{message}. Nothing was verified.",
            output_format=args.format,
            code=code,
            verdict="ERROR",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


def _decode_key_text(args: argparse.Namespace, data: bytes, option: str) -> str | int:
    """The text of a key file read with _read_input_once, or exit 3 when it is not UTF-8."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        print(
            format_error(
                f"The {option} file is not UTF-8 text. Nothing was verified.",
                output_format=args.format,
                code="KEY_LOAD_ERROR",
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR


def _caller_key_source(
    args: argparse.Namespace,
    key_data: str | bytes | None,
    supplied_via: str,
    detail: str | None = None,
    *,
    pin_required: bool = False,
) -> Any:
    """Describe a caller-supplied key and enforce --expect-fingerprint.

    With ``pin_required``, a passing result under a key the caller did not pin
    becomes VERIFIED_LIMITED with ``key_not_pinned`` (exit 1): ``main`` applies
    this to the exit code through ``args.pin_key_source``.

    Returns a KeySource, or an exit code when the expected fingerprint is
    malformed (ERROR) or does not match the supplied key (FAILED).
    """
    from specora_verify.key_source import KeySource, normalize_fingerprint
    from specora_verify.verdict import FAILED

    expected = None
    raw_expected = getattr(args, "expect_fingerprint", None)
    if raw_expected is not None:
        try:
            expected = normalize_fingerprint(raw_expected)
        except ValueError as exc:
            print(
                format_error(str(exc), output_format=args.format, code="BAD_FINGERPRINT"),
                file=sys.stderr,
            )
            return EXIT_ERROR
    key_source = KeySource.from_key_data(
        key_data, supplied_via=supplied_via, expected_fingerprint=expected, detail=detail
    )
    if expected is not None and not key_source.expected_fingerprint_match:
        print(
            format_error(
                f"The key supplied with {supplied_via} has fingerprint "
                f"{key_source.fingerprint or 'unreadable'}, not the expected {expected}. "
                "Nothing was verified.",
                output_format=args.format,
                code="KEY_FINGERPRINT_MISMATCH",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL
    if pin_required:
        key_source.pin_required = True
        args.pin_key_source = key_source
    return key_source


def _unpinned_key_exit(args: argparse.Namespace, exit_code: int) -> int:
    """Turn a pass under an unpinned caller key into VERIFIED_LIMITED, exit 1.

    Commands that verify only with a caller-supplied key report VERIFIED
    only when the caller pinned that key with --expect-fingerprint, as
    ``verify`` reports VERIFIED only for a key a revocation list names as
    active.
    """
    key_source = getattr(args, "pin_key_source", None)
    if exit_code != EXIT_PASS or key_source is None or not key_source.limits_verdict:
        return exit_code
    from specora_verify.verdict import LIMIT_KEY_NOT_PINNED, VERIFIED_LIMITED, describe

    if args.format == "text":
        print(f"Verdict: {describe(VERIFIED_LIMITED, [LIMIT_KEY_NOT_PINNED])}", file=sys.stderr)
    return EXIT_WARN


def _skip_limitation(args: argparse.Namespace) -> list[str]:
    """``signatures_not_checked`` when the run was told not to check signatures."""
    from specora_verify.verdict import LIMIT_SIGNATURES_NOT_CHECKED

    skipped = getattr(args, "skip_signature", False) or getattr(args, "skip_signatures", False)
    return [LIMIT_SIGNATURES_NOT_CHECKED] if skipped else []


def _note_limitations(args: argparse.Namespace, *limitations: str) -> None:
    """Record checks that did not run, for the verdict main() reports."""
    noted = getattr(args, "verdict_limitations", None)
    if noted is None:
        noted = []
        args.verdict_limitations = noted
    noted.extend(limitations)


def _final_verdict(
    args: argparse.Namespace,
    exit_code: int,
    given: str | None,
    limitations: list[str],
    key_source: Any = None,
) -> tuple[str, list[str]]:
    """The verdict and limitations that agree with ``exit_code``.

    ``exit_code`` is the code after the key pin rule and before ``--ci``
    mapping. Receipts and JSON output both use this, so neither can state a
    verdict the exit code contradicts.
    """
    from specora_verify.verdict import (
        ALL_LIMITATIONS,
        ERROR,
        FAILED,
        LIMIT_EVIDENCE_NOT_CHECKED,
        LIMIT_KEY_NOT_PINNED,
        NO_EVIDENCE,
        NOT_VERIFIED,
        VERIFIED,
        VERIFIED_LIMITED,
    )

    hint = getattr(args, "verdict_hint", None)
    if hint is not None:
        given = hint
    noted = [*limitations, *getattr(args, "verdict_limitations", []), *_skip_limitation(args)]
    if exit_code == EXIT_PASS:
        verdict = VERIFIED_LIMITED if noted else VERIFIED
    elif exit_code == EXIT_WARN:
        verdict = VERIFIED_LIMITED
        if key_source is not None and getattr(key_source, "limits_verdict", False):
            noted.append(LIMIT_KEY_NOT_PINNED)
        if not noted:
            noted = [LIMIT_EVIDENCE_NOT_CHECKED]
    elif exit_code == EXIT_FAIL:
        verdict = given if given in (FAILED, NO_EVIDENCE) else FAILED
        noted = []
    else:
        verdict = given if given in (NOT_VERIFIED, ERROR) else NOT_VERIFIED
        noted = []
    # One order everywhere, so a receipt and the JSON document list the same.
    order = {name: i for i, name in enumerate(ALL_LIMITATIONS)}
    unique = list(dict.fromkeys(noted))
    return verdict, sorted(unique, key=lambda name: order.get(name, len(order)))


# Commands whose stdout under --format json is one result document carrying
# the run's verdict. main() captures what they print and writes exactly one
# JSON document whose verdict and limitations agree with the exit code.
_VERDICT_COMMANDS = frozenset(
    {
        "verify",
        "verify-log",
        "vectors verify",
        "manifest verify",
        "bundle verify",
        "anchor verify",
        "anchor vectors verify",
        "receipt verify",
        "receipt vectors verify",
        "certify check",
        "certify verify",
        "certify vectors verify",
        "verify-external-anchor",
        "verify-external-anchor-chain",
        "mirror verify-latest",
        "mirror verify-anchors",
        "witness verify",
        "witness verify-network",
        "registry verify",
        "registry verify-chain",
        "stp verify",
        "stp vectors verify",
        "stp certify check",
        "stp certify verify",
        "stp certify vectors verify",
        "agent-identity verify",
        "regulatory-export verify",
        "package verify",
    }
)

# Usage errors of these print ``Verdict: ERROR`` in text. emit-receipt writes
# a receipt that carries a verdict; with --out its text report ends with the
# verdict line, and without --out its stdout is the receipt itself.
_TEXT_VERDICT_COMMANDS = _VERDICT_COMMANDS | {"emit-receipt"}


def _command_path(args: argparse.Namespace) -> str:
    """The command words, for example ``stp certify verify``."""
    command = getattr(args, "command", None)
    if not command:
        return ""
    parts = [command]
    while True:
        key = "_".join(p.replace("-", "_") for p in parts) + "_command"
        value = getattr(args, key, None)
        if not isinstance(value, str) or not value:
            return " ".join(parts)
        parts.append(value)


def _json_documents(text: str) -> tuple[list[Any], str]:
    """The JSON values in ``text``, in order, and the text between them."""
    decoder = json.JSONDecoder()
    docs: list[Any] = []
    rest: list[str] = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        if text[pos] in "{[":
            try:
                value, pos = decoder.raw_decode(text, pos)
            except json.JSONDecodeError:
                pass
            else:
                docs.append(value)
                continue
        end = text.find("\n", pos)
        end = len(text) if end == -1 else end + 1
        rest.append(text[pos:end])
        pos = end
    return docs, "".join(rest)


def _finish_json(
    args: argparse.Namespace, captured: str, errors: str, exit_code: int, final_code: int
) -> tuple[str, str]:
    """One JSON document for a verification command, and its other stderr text.

    ``captured`` is what the command wrote to stdout and ``errors`` what it
    wrote to stderr. JSON error documents from stderr go into the result
    document under ``error``, so the run prints exactly one JSON document.
    ``exit_code`` is the code before ``--ci`` mapping and ``final_code`` the
    code the process exits with.
    """
    docs, stray = _json_documents(captured)
    error_docs, other_errors = _json_documents(errors)
    if len(docs) == 1 and isinstance(docs[0], dict):
        doc: dict[str, Any] = docs[0]
    else:
        doc = {"valid": False}
        if docs or stray.strip():
            doc["output"] = [*docs, *([stray.strip()] if stray.strip() else [])]
    if error_docs:
        doc["error"] = error_docs[0] if len(error_docs) == 1 else error_docs
    given = doc.get("verdict")
    if not isinstance(given, str):
        for item in error_docs:
            if isinstance(item, dict) and isinstance(item.get("verdict"), str):
                given = item["verdict"]
    listed = doc.get("limitations")
    limitations = [x for x in listed if isinstance(x, str)] if isinstance(listed, list) else []
    verdict, limitations = _final_verdict(
        args,
        exit_code,
        given if isinstance(given, str) else None,
        limitations,
        getattr(args, "pin_key_source", None),
    )
    doc["verdict"] = verdict
    doc["limitations"] = limitations
    doc["exit_code"] = final_code
    if final_code != exit_code:
        doc["ci_mode"] = {
            "original_status": exit_code_name(exit_code),
            "mapped_status": exit_code_name(final_code),
        }
    # Keep the command's own layout: one line stays one line.
    indent = 2 if "\n" in captured.strip() or not captured.strip() else None
    return json.dumps(doc, indent=indent), other_errors


def _queue_receipt(
    args: argparse.Namespace,
    receipt: dict[str, Any],
    *,
    verdict: str | None,
    limitations: list[str],
    key_source: Any = None,
) -> None:
    """Hold a receipt until main() knows the run's final verdict and exit code."""
    args.pending_receipt = (receipt, verdict, list(limitations), key_source)


def _write_pending_receipt(args: argparse.Namespace, exit_code: int) -> int:
    """Write a queued receipt whose verdict matches ``exit_code``.

    ``exit_code`` is the code after the key pin rule and before ``--ci``
    mapping. The receipt gains a top-level ``verdict`` and ``limitations``
    and, when a caller-supplied key was used, ``key_source``; a nested
    result that has a verdict gets the same one.
    """
    pending = getattr(args, "pending_receipt", None)
    if pending is None:
        return exit_code
    receipt, given, limitations, key_source = pending
    if key_source is None:
        key_source = getattr(args, "pin_key_source", None)
    verdict, limitations = _final_verdict(args, exit_code, given, limitations, key_source)
    receipt["verdict"] = verdict
    receipt["limitations"] = limitations
    if key_source is not None:
        receipt["key_source"] = key_source.to_dict()
    nested = receipt.get("result")
    if isinstance(nested, dict) and "verdict" in nested:
        nested["verdict"] = verdict
        nested["limitations"] = limitations
    # The verdict is final from here: a signal no longer stops the run, so a
    # written receipt is always reported.
    _signals.hold()
    try:
        args.emit_receipt.write_text(
            json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8", newline="\n"
        )
    except OSError as e:
        print(
            format_error(
                f"Failed to write receipt: {e}", output_format=args.format, code="WRITE_ERROR"
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.format == "text":
        print(f"\nReceipt written to: {args.emit_receipt}")
    return exit_code


def _registry_key_source(args: argparse.Namespace, registry_data: bytes) -> Any:
    """Key-source record for witness keys taken from a caller-supplied registry.

    ``registry_data`` is the registry file as read once by _read_input_once;
    the witness keys are parsed from the same bytes. Applies
    --expect-registry-sha256: a malformed value is an ERROR and a
    registry with another SHA-256 is FAILED (both returned as exit codes).
    When signatures are checked, the record is the run's pin key source, so
    a pass without the pin is VERIFIED_LIMITED with ``key_not_pinned``.
    """
    import hashlib

    from specora_verify.key_source import KeySource
    from specora_verify.verdict import FAILED

    expected = None
    raw = getattr(args, "expect_registry_sha256", None)
    if raw is not None:
        text = raw.strip()
        if text.lower().startswith("sha256:"):
            text = text[len("sha256:") :]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
            print(
                format_error(
                    "--expect-registry-sha256 must be a SHA-256 hash (64 hex characters), "
                    f"got '{raw}'. Nothing was verified.",
                    output_format=args.format,
                    code="USAGE_ERROR",
                    verdict="ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
        expected = text.lower()
    key_source = KeySource(
        supplied_via="--registry",
        key_file_sha256=hashlib.sha256(registry_data).hexdigest(),
        expected_key_file_sha256=expected,
        detail="Witness keys are taken from the registry file as given.",
        pin_option="--expect-registry-sha256",
    )
    if expected is not None and expected != key_source.key_file_sha256:
        print(
            format_error(
                f"The --registry file has SHA-256 {key_source.key_file_sha256}, not the "
                f"expected {expected}. Nothing was verified.",
                output_format=args.format,
                code="REGISTRY_SHA256_MISMATCH",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL
    if not getattr(args, "skip_signature", False):
        key_source.pin_required = True
        args.pin_key_source = key_source
    return key_source


def _expect_registry_without_registry(args: argparse.Namespace) -> int | None:
    """--expect-registry-sha256 with no --registry is a usage error."""
    if getattr(args, "expect_registry_sha256", None) is None:
        return None
    print(
        format_error(
            "--expect-registry-sha256 needs --registry: there is no registry to compare.",
            output_format=args.format,
            code="USAGE_ERROR",
            verdict="ERROR",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


def _expect_fingerprint_without_key(args: argparse.Namespace, key_option: str) -> int | None:
    """--expect-fingerprint with no key to compare is a usage error."""
    if getattr(args, "expect_fingerprint", None) is None:
        return None
    print(
        format_error(
            f"--expect-fingerprint needs {key_option}: there is no key to compare.",
            output_format=args.format,
            code="USAGE_ERROR",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


class InputRejectedError(Exception):
    """An input was read and refused before any check ran.

    Carries the exit code; the message has already been printed.
    """

    def __init__(self, exit_code: int) -> None:
        super().__init__(exit_code)
        self.exit_code = exit_code


def _load_json_file(
    path: Path, output_format: str, *, require_object: bool = True
) -> dict[str, Any] | None:
    """Load a JSON input file strictly, printing errors as needed.

    Returns None when the file is missing or is not JSON (the caller exits
    with ERROR). Raises InputRejectedError (FAILED, exit 2) when the JSON repeats a
    key, or, with ``require_object``, when it is not a JSON object.
    """
    from specora_verify.verdict import FAILED

    if not path.exists():
        print(
            format_error(
                f"File not found: {path}", output_format=output_format, code="FILE_NOT_FOUND"
            ),
            file=sys.stderr,
        )
        return None

    try:
        data: Any = loads_strict(path.read_text(encoding="utf-8"))
    except DuplicateKeyError as e:
        print(
            format_error(
                f"{path}: {e}. The input is ambiguous and was not checked.",
                output_format=output_format,
                code="DUPLICATE_KEY",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        raise InputRejectedError(EXIT_FAIL) from e
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as e:
        print(
            format_error(
                f"Failed to parse {path}: {e}", output_format=output_format, code="PARSE_ERROR"
            ),
            file=sys.stderr,
        )
        return None
    if require_object and not isinstance(data, dict):
        print(
            format_error(
                f"{path}: must be a JSON object, got {type(data).__name__}. Nothing was checked.",
                output_format=output_format,
                code="NOT_AN_OBJECT",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        raise InputRejectedError(EXIT_FAIL)
    return data  # type: ignore[no-any-return]


# Upstream per-record signature verification status. Recorded in bundle
# metadata (``metadata.upstream_signatures``) and surfaced on stderr so a user
# never mistakes an unverified signed export for a verified one. Three states:
#   "verified"           — records carried upstream signatures AND --public-key
#                          was supplied, so the surviving records were checked.
#   "present_unverified" — records carried upstream signatures but no
#                          --public-key was supplied, so verification was
#                          skipped; the records are ingested as-is.
#   "absent"             — no record carried an upstream signature (the common
#                          case for readers whose upstream has no per-record
#                          signing: cloudtrail, azure-cl, openai, langsmith).
UPSTREAM_SIG_VERIFIED = "verified"
UPSTREAM_SIG_PRESENT_UNVERIFIED = "present_unverified"
UPSTREAM_SIG_ABSENT = "absent"


def _classify_upstream_signatures(result: Any, public_key_path: Any) -> str:
    """Classify whether a read's upstream signatures were verified.

    ``ReadResult.upstream_key_id`` is the cross-reader "signatures present"
    signal: per the reader contract it is ``None`` when the upstream export is
    unsigned and set to the upstream key id when records carry per-record
    signatures. Today only the Anthropic reader emits signed records; the other
    readers' upstreams have no per-record signing and leave it ``None``.

    Verification was attempted iff a ``--public-key`` was supplied (readers that
    cannot verify, e.g. cloudtrail, already emit a "provided but ignored"
    warning and leave ``upstream_key_id`` ``None``, so they classify as
    ``absent`` rather than a false ``verified``).
    """
    signatures_present = getattr(result, "upstream_key_id", None) is not None
    if not signatures_present:
        return UPSTREAM_SIG_ABSENT
    if public_key_path is not None:
        return UPSTREAM_SIG_VERIFIED
    return UPSTREAM_SIG_PRESENT_UNVERIFIED


def _dispatch_read(args: argparse.Namespace, provider: str) -> int:
    """Shared dispatch path for every ``specora-verify read <provider>`` subcommand.

    **Architectural contract.** This helper is the single code path every provider
    reader subcommand goes through. A new reader integrates as follows:

    1. Implement ``ReaderProtocol`` in ``specora_verify/readers/<provider>.py``.
    2. Register via the ``@reader("<provider>")`` decorator so it lands in
       the ``READERS`` dict at import time.
    3. Add an ``argparse`` subparser under ``read_sub`` with the standard
       argument set — ``--input``, ``--key-id``, ``--public-key``,
       ``--schema-version``, ``--non-strict``, ``--out`` — matching the
       shape ``_dispatch_read`` expects on ``args``.
    4. Add a one-line ``cmd_read_<provider>`` wrapper that returns
       ``_dispatch_read(args, "<provider>")`` and wire it into the
       ``args.read_command`` elif ladder below.

    A reader that needs to bypass this path (different argument shape,
    different output contract, non-canonical bundle emission) needs a
    design note reviewed by the maintainers first. Do not silently fork the
    dispatch layer: the point of this helper is that every new reader inherits
    identical CLI ergonomics, warning surfacing, canonical JSON output,
    and exit-code handling without re-implementing them.
    """
    from specora_verify.canonical import canonical_json_str
    from specora_verify.errors import ReaderError
    from specora_verify.readers import PREVIEW_WARNING, get_reader, is_preview_reader
    from specora_verify.readers.not_mapped import empty_result_message
    from specora_verify.readers.not_mapped import total as not_mapped_total

    # A preview reader was tested with synthetic records only. Say so before
    # producing a bundle, so that nobody takes its output for more than that.
    if is_preview_reader(provider):
        print(
            f"warning: '{provider}' reader is [preview] — {PREVIEW_WARNING}",
            file=sys.stderr,
        )

    unused_key = _unused_reader_key_error(args, provider)
    if unused_key is not None:
        return unused_key

    key_source = None
    upstream_key_data: bytes | None = None
    if args.public_key is not None:
        key_read = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_read, int):
            return key_read
        upstream_key_data = key_read
        key_source = _caller_key_source(
            args,
            upstream_key_data,
            "--public-key",
            detail="Used only for upstream per-record signatures.",
        )
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key")
        if usage is not None:
            return usage

    try:
        reader_impl = get_reader(provider)
        result = reader_impl.read(
            input_path=args.input,
            key_id=args.key_id,
            public_key_path=args.public_key,
            public_key_data=upstream_key_data,
            schema_version=args.schema_version,
            strict=not args.non_strict,
        )
    except ReaderError as exc:
        print(
            format_error(
                str(exc),
                output_format=args.format,
                code=getattr(exc, "code", "READER_ERROR"),
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if result.record_count == 0 and not getattr(args, "allow_empty", False):
        from specora_verify.verdict import NO_EVIDENCE

        print(
            format_error(
                f"{empty_result_message(provider, result.not_mapped)}; no bundle was written. "
                "Pass --allow-empty to emit an empty bundle anyway.",
                output_format=args.format,
                code="EMPTY_INPUT",
                verdict=NO_EVIDENCE,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL

    # Record the upstream-signature verification status in bundle
    # metadata. The bundle's content_hash covers {"records": ...} only, so
    # adding a metadata key here does not perturb it.
    sig_status = _classify_upstream_signatures(result, args.public_key)
    metadata = result.bundle_payload.get("metadata")
    if isinstance(metadata, dict):
        metadata["upstream_signatures"] = sig_status

    # If the upstream records carried per-record signatures we did NOT
    # verify (no --public-key supplied), warn loudly so a user does not assume
    # the upstream signatures were checked when they were merely passed through.
    if sig_status == UPSTREAM_SIG_PRESENT_UNVERIFIED:
        print(
            f"warning: '{provider}' export carries per-record upstream "
            "signatures that were NOT verified (no --public-key supplied). "
            "Pass --public-key <path> to verify them; bundle metadata records "
            "upstream_signatures=present_unverified.",
            file=sys.stderr,
        )

    output = canonical_json_str(result.bundle_payload)
    _signals.hold()  # the bundle is final: written whole, never disowned
    if args.out:
        args.out.write_text(output + "\n", encoding="utf-8", newline="\n")
    else:
        print(output)

    if args.format == "json":
        summary = {
            "provider": result.provider,
            "schema_version": result.schema_version,
            "record_count": result.record_count,
            "upstream_key_id": result.upstream_key_id,
            "upstream_signatures": sig_status,
            "warnings": list(result.warnings),
            "not_mapped": [group.to_dict() for group in result.not_mapped],
            "out": str(args.out) if args.out else None,
        }
        if key_source is not None and sig_status == UPSTREAM_SIG_VERIFIED:
            summary["key_source"] = key_source.to_dict()
        print(json.dumps(summary), file=sys.stderr)
    else:
        print(
            f"read {provider}: {result.record_count} records, "
            f"{not_mapped_total(result.not_mapped)} not mapped, "
            f"schema {result.schema_version}, "
            f"{len(result.warnings)} warnings",
            file=sys.stderr,
        )
        if key_source is not None and sig_status == UPSTREAM_SIG_VERIFIED:
            for line in key_source.text_lines():
                if line.strip():
                    print(f"  {line.strip()}", file=sys.stderr)
        for warning in result.warnings:
            print(f"  warning: {warning}", file=sys.stderr)

    return EXIT_PASS


def _unused_reader_key_error(args: argparse.Namespace, provider: str) -> int | None:
    """Refuse --public-key for a reader that has no upstream signatures to check."""
    from specora_verify.readers import READERS_THAT_USE_PUBLIC_KEY

    if getattr(args, "public_key", None) is None or provider in READERS_THAT_USE_PUBLIC_KEY:
        return None
    print(
        format_error(
            f"--public-key cannot be used with the '{provider}' reader: its exports carry "
            "no per-record signatures, so there is nothing to check the key against. "
            "Remove the option. Nothing was read.",
            output_format=args.format,
            code="USAGE_ERROR",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


def cmd_read_anthropic(args: argparse.Namespace) -> int:
    """Handle: specora-verify read anthropic --input <jsonl> ..."""
    return _dispatch_read(args, "anthropic")


def cmd_read_cloudtrail(args: argparse.Namespace) -> int:
    """Handle: specora-verify read cloudtrail --input <json> ..."""
    return _dispatch_read(args, "cloudtrail")


def cmd_read_azure_cl(args: argparse.Namespace) -> int:
    """Handle: specora-verify read azure-cl --input <json> ..."""
    return _dispatch_read(args, "azure-cl")


def cmd_read_openai(args: argparse.Namespace) -> int:
    """Handle: specora-verify read openai --input <json> ..."""
    return _dispatch_read(args, "openai")


def cmd_read_langsmith(args: argparse.Namespace) -> int:
    """Handle: specora-verify read langsmith --input <json> ..."""
    return _dispatch_read(args, "langsmith")


def cmd_run(args: argparse.Namespace) -> int:
    """Handle: specora-verify run --provider <p> --input <f> ... --out <dir>

    End-to-end orchestration. Imports the orchestration module
    lazily so the core ``read`` / ``verify`` paths stay independent of
    the ``cryptography`` optional dependency (signing requires it, but
    stdlib-only verification does not).
    """
    from specora_verify.errors import ReaderError
    from specora_verify.orchestration import EmptyInputError, OrchestrationError, run_pipeline
    from specora_verify.readers.not_mapped import total as not_mapped_total
    from specora_verify.verdict import NO_EVIDENCE

    unused_key = _unused_reader_key_error(args, args.provider)
    if unused_key is not None:
        return unused_key

    key_source = None
    upstream_key_data: bytes | None = None
    if args.public_key is not None:
        key_read = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_read, int):
            return key_read
        upstream_key_data = key_read
        key_source = _caller_key_source(
            args,
            upstream_key_data,
            "--public-key",
            detail="Used only for upstream per-record signatures.",
        )
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key")
        if usage is not None:
            return usage

    try:
        result = run_pipeline(
            provider=args.provider,
            input_path=args.input,
            key_id=args.key_id,
            private_key_path=args.private_key,
            out_dir=args.out,
            public_key_path=args.public_key,
            public_key_data=upstream_key_data,
            schema_version=args.schema_version,
            strict=not args.non_strict,
            allow_empty=getattr(args, "allow_empty", False),
        )
    except EmptyInputError as exc:
        print(
            format_error(
                str(exc),
                output_format=args.format,
                code="EMPTY_INPUT",
                verdict=NO_EVIDENCE,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL
    except ReaderError as exc:
        print(
            format_error(
                str(exc),
                output_format=args.format,
                code=getattr(exc, "code", "READER_ERROR"),
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    except OrchestrationError as exc:
        print(
            format_error(
                str(exc),
                output_format=args.format,
                code="ORCHESTRATION_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if args.format == "json":
        summary = {
            "provider": result.provider,
            "record_count": result.record_count,
            "payload_sha256": result.payload_sha256,
            "warnings": list(result.warnings),
            "not_mapped": [group.to_dict() for group in result.not_mapped],
            "bundle_dir": str(result.bundle_dir),
            "payload": str(result.payload_path),
            "signature": str(result.signature_path),
            "public_key": str(result.public_key_path),
            "metadata": str(result.metadata_path),
        }
        if key_source is not None:
            summary["upstream_key_source"] = key_source.to_dict()
        print(json.dumps(summary))
    else:
        print(
            f"run {result.provider}: {result.record_count} records, "
            f"{not_mapped_total(result.not_mapped)} not mapped -> {result.bundle_dir}",
            file=sys.stderr,
        )
        print(f"  payload:    {result.payload_path}", file=sys.stderr)
        print(f"  signature:  {result.signature_path}", file=sys.stderr)
        print(f"  public key: {result.public_key_path}", file=sys.stderr)
        print(f"  metadata:   {result.metadata_path}", file=sys.stderr)
        for warning in result.warnings:
            print(f"  warning: {warning}", file=sys.stderr)
        if key_source is not None:
            for line in key_source.text_lines():
                if line.strip():
                    print(f"  upstream {line.strip()}", file=sys.stderr)
        print(
            "verify with: specora-verify verify "
            f"--artifact {result.payload_path} "
            f"--signature {result.signature_path} "
            f"--public-key {result.public_key_path}",
            file=sys.stderr,
        )
        print(
            "  note: this run wrote that public key from your --private-key. Verifying "
            "with it shows the payload is unchanged since this run signed it; it does "
            "not show who produced the provider export.",
            file=sys.stderr,
        )

    return EXIT_PASS


def cmd_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify vectors verify"""
    result = verify_vectors(args.vectors_dir)
    print(format_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_manifest_hash(args: argparse.Namespace) -> int:
    """Handle: specora-verify manifest hash <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    hash_value = compute_manifest_hash(payload)
    print(format_hash_result(hash_value, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


def cmd_manifest_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify manifest verify <file>"""
    # A repeated key makes the manifest ambiguous: other tools may read the
    # first value where this one reads the last. _load_json_file refuses it.
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = validate_manifest(
        payload,
        expected_hash=args.expected_hash,
        spec_id=args.spec_id,
        schema_version=args.schema_version,
    )
    print(format_manifest_result(result, output_format=args.format, file_path=str(args.file)))
    if not result.valid:
        return EXIT_FAIL
    return _structure_only_exit(args, args.expected_hash is not None, "--expected-hash")


def _structure_only_exit(args: argparse.Namespace, expected_given: bool, option: str) -> int:
    """Exit code for a structural check that passed.

    VERIFIED only when the caller's expected hash was compared; otherwise no
    signature and no expected value was checked, so the input is not
    authenticated: VERIFIED_LIMITED with ``not_authenticated``, as for
    ``bundle verify``, exit 1 (0 with --allow-unauthenticated).
    """
    if expected_given:
        return EXIT_PASS
    from specora_verify.verdict import (
        LIMIT_NOT_AUTHENTICATED,
        VERIFIED_LIMITED,
        exit_code_for,
    )

    _note_limitations(args, LIMIT_NOT_AUTHENTICATED)
    if args.format == "text":
        # main() ends the stdout report with the verdict line; this says why.
        print(
            f"Structure only: give {option} to compare it with a value you trust.",
            file=sys.stderr,
        )
    return exit_code_for(
        VERIFIED_LIMITED, limitation_accepted=getattr(args, "allow_unauthenticated", False)
    )


def cmd_bundle_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify bundle verify <file>"""
    if not args.file.exists() or not args.file.is_file():
        # A folder, a device or a missing path is an unusable input, not a
        # failed verification: nothing was checked.
        message = (
            f"File not found: {args.file}"
            if not args.file.exists()
            else f"{args.file} is not a regular file; bundle verify takes a bundle .zip file"
        )
        print(
            format_error(
                f"{message}. Nothing was verified.",
                output_format=args.format,
                code="FILE_NOT_FOUND" if not args.file.exists() else "USAGE_ERROR",
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    from specora_verify.validators.bundle import DEFAULT_MAX_UNCOMPRESSED_BYTES
    from specora_verify.verdict import exit_code_for

    limit = getattr(args, "max_uncompressed_bytes", None)
    if limit is None:
        limit = DEFAULT_MAX_UNCOMPRESSED_BYTES
    elif limit < 1:
        print(
            format_error(
                f"--max-uncompressed-bytes must be a positive number of bytes, got {limit}. "
                "Nothing was verified.",
                output_format=args.format,
                code="USAGE_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    extract_to = getattr(args, "extract_to", None)
    if extract_to is not None:
        # A target that cannot be used is a usage error, found before any work.
        from specora_verify.validators.extract import ExtractionError, check_target

        try:
            check_target(extract_to)
        except ExtractionError as exc:
            print(
                format_error(
                    f"--extract-to: {exc}. Nothing was verified.",
                    output_format=args.format,
                    code="USAGE_ERROR",
                    verdict="ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

    result = verify_bundle(
        args.file,
        max_uncompressed_bytes=limit,
        extract_to=extract_to,
        allow_unauthenticated=getattr(args, "allow_unauthenticated", False),
    )
    print(format_bundle_result(result, output_format=args.format))
    if result.extraction_attempted and result.extraction_error is not None:
        # The verdict was a full pass, but the requested extraction failed.
        from specora_verify.verdict import ERROR

        args.verdict_hint = ERROR
        return EXIT_ERROR
    return exit_code_for(
        result.verdict,
        limitation_accepted=getattr(args, "allow_unauthenticated", False),
    )


def _conflicting_options(args: argparse.Namespace, options: dict[str, str]) -> int | None:
    """Refuse a command given two options that contradict each other.

    ``options`` maps argparse attribute names to the option names shown to
    the user. At most one may be set; otherwise the command would have to
    ignore one of them silently.
    """
    # An option given an empty value still counts as given.
    given = [
        flag for attr, flag in options.items() if getattr(args, attr, None) not in (None, False)
    ]
    if len(given) < 2:
        return None
    print(
        format_error(
            f"{' and '.join(given)} cannot be used together; the command would have to "
            "ignore one of them. Give only one.",
            output_format=getattr(args, "format", "text"),
            code="CONFLICTING_OPTIONS",
        ),
        file=sys.stderr,
    )
    return EXIT_ERROR


def _resolve_issuer_key_hex(args: argparse.Namespace) -> str:
    """Resolve the issuer public key hex from the offline or network options.

    Offline first: --issuer-key-hex, then --issuer-key-file. --issuer-url is the
    only option that touches the network, and only because the user named the URL.
    """
    if getattr(args, "issuer_key_hex", None):
        key_hex: str = args.issuer_key_hex
        return key_hex.strip()
    if getattr(args, "issuer_key_file", None):
        data = _read_input_once(args, Path(args.issuer_key_file), "--issuer-key-file")
        if isinstance(data, int):
            raise _InputReportedError(data)
        return data.decode("utf-8").strip()
    if getattr(args, "issuer_url", None):
        return _fetch_issuer_key_hex(args.issuer_url)
    raise ValueError("provide one of --issuer-key-hex, --issuer-key-file, or --issuer-url")


def _fetch_issuer_key_hex(url: str) -> str:
    """Fetch the published issuer root JSON and return its public_key_hex.

    The published root (e.g. specora-demo-root-v1) serializes only the public
    half of the issuer key plus its fingerprint.
    """
    import urllib.request
    from urllib.parse import urlparse

    from specora_verify import __version__

    # Restrict to network schemes. urlopen() otherwise honors file:// (and
    # custom schemes), which would turn an operator-supplied --issuer-url into a
    # local-file read primitive. Validate before opening (closes bandit B310).
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError(f"issuer URL must use http(s), got: {url!r}")

    # Send an explicit User-Agent. The default urllib UA ("Python-urllib/X") is
    # rejected (HTTP 403) by the published-root endpoint's edge, whereas a named
    # client UA is allowed (the sample bundle script sets one for the same
    # reason). Without this, the convenience --issuer-url path fails for users.
    request = urllib.request.Request(  # noqa: S310 — scheme validated above
        url, headers={"User-Agent": f"specora-verify/{__version__}"}
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310 # nosec B310
            payload = loads_strict(resp.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"failed to fetch issuer root from {url}: {exc}") from exc
    key = payload.get("public_key_hex")
    if not isinstance(key, str) or not key:
        raise ValueError(f"{url} did not return a 'public_key_hex' field")
    return key


def cmd_agent_identity_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify agent-identity verify <cert.json> --issuer-*"""
    from specora_verify.agent_identity import validate_agent_identity_certificate

    conflict = _conflicting_options(
        args,
        {
            "issuer_key_hex": "--issuer-key-hex",
            "issuer_key_file": "--issuer-key-file",
            "issuer_url": "--issuer-url",
        },
    )
    if conflict is not None:
        return conflict

    cert = _load_json_file(args.file, args.format)
    if cert is None:
        return EXIT_ERROR

    try:
        issuer_hex = _resolve_issuer_key_hex(args)
    except _InputReportedError as reported:
        return reported.exit_code
    except (ValueError, OSError) as exc:
        print(
            format_error(str(exc), output_format=args.format, code="ISSUER_KEY_ERROR"),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if len(issuer_hex) != 64 or any(c not in "0123456789abcdefABCDEF" for c in issuer_hex):
        print(
            format_error(
                "issuer public key must be 64 hex characters (raw Ed25519 public key)",
                output_format=args.format,
                code="ISSUER_KEY_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if getattr(args, "issuer_key_hex", None):
        supplied_via, detail = "--issuer-key-hex", None
    elif getattr(args, "issuer_key_file", None):
        supplied_via, detail = "--issuer-key-file", None
    else:
        supplied_via = "--issuer-url"
        detail = "The key was fetched from a URL the caller named; the URL is not a pin."
    key_source = _caller_key_source(
        args, issuer_hex, supplied_via, detail=detail, pin_required=True
    )
    if isinstance(key_source, int):
        return key_source

    result = validate_agent_identity_certificate(cert, issuer_public_key_hex=issuer_hex)
    if args.format == "json":
        print(
            json.dumps(
                {
                    "verification": "PASS" if result.valid else "FAIL",
                    "verdict": (
                        "FAILED"
                        if not result.valid
                        else "VERIFIED_LIMITED"
                        if key_source.limits_verdict
                        else "VERIFIED"
                    ),
                    "limitations": (
                        ["key_not_pinned"] if result.valid and key_source.limits_verdict else []
                    ),
                    "reason": result.reason,
                    "issuer_key_fingerprint": result.issuer_key_fingerprint,
                    "key_source": key_source.to_dict(),
                }
            )
        )
    else:
        if result.valid:
            subject = cert.get("subject", {})
            print("verification: PASS")
            print(f"  agent_id:    {subject.get('agent_id')}")
            print(f"  org_id:      {subject.get('org_id')}")
            print(f"  fingerprint: {result.issuer_key_fingerprint}")
            for line in key_source.text_lines():
                print(line)
        else:
            print(f"verification: FAIL ({result.reason})", file=sys.stderr)
    return EXIT_PASS if result.valid else EXIT_FAIL


def _read_public_keys_document(args: argparse.Namespace, path: Path) -> tuple[Any] | int:
    """Read and parse a --public-keys-json file once.

    Returns the parsed document in a one-item tuple (the document itself may
    be any JSON value, a number included, so it is never returned bare), or
    exit code 3. A repeated key raises DuplicateKeyError, which the command
    reports as FAILED (DUPLICATE_KEY), as for every other JSON input.
    """
    data = _read_input_once(args, path, "--public-keys-json")
    if isinstance(data, int):
        return data
    try:
        return (loads_strict(data.decode("utf-8")),)
    except DuplicateKeyError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, ValueError) as exc:
        print(
            format_error(
                f"Failed to parse the --public-keys-json file {path}: {exc}. Nothing was verified.",
                output_format=args.format,
                code="PARSE_ERROR",
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR


def cmd_regulatory_export_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify regulatory-export verify <export.json> --public-key*

    Checks that need no key run first: an unattested export, a rejected
    field, a malformed field or a seal mismatch is FAILED (exit 2) whatever
    the key. Then the key is taken from --public-key-file or, by the
    export's attestation_key_id, from --public-keys-json, and the signature
    is checked. A pass under a key not pinned with --expect-fingerprint is
    VERIFIED_LIMITED (key_not_pinned, exit 1); a key the document marks
    retired is VERIFIED_LIMITED (key_retired, exit 1); a revoked key is
    FAILED. A missing, unreadable or unusable key is ERROR (exit 3), and a
    missing crypto extra is NOT_VERIFIED (exit 3).
    """
    from specora_verify.errors import CryptoUnavailableError, VerificationError
    from specora_verify.key_source import attach_key_source
    from specora_verify.output import format_regulatory_export_result
    from specora_verify.regulatory_export import (
        check_export_contents,
        select_public_key,
        verify_regulatory_export,
    )
    from specora_verify.signature import require_crypto
    from specora_verify.verdict import VERIFIED, VERIFIED_LIMITED

    conflict = _conflicting_options(
        args,
        {"public_key_file": "--public-key-file", "public_keys_json": "--public-keys-json"},
    )
    if conflict is not None:
        return conflict
    if args.public_key_file is None and args.public_keys_json is None:
        print(
            format_error(
                "regulatory-export verify needs --public-key-file or --public-keys-json: "
                "the attestation cannot be checked without a key. Nothing was verified.",
                output_format=args.format,
                code="USAGE_ERROR",
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # A missing crypto extra is NOT_VERIFIED before any input is judged.
    require_crypto()

    export = _load_json_file(args.file, args.format)
    if export is None:
        return EXIT_ERROR

    # Read the key input exactly once: the pin and the signature check use
    # the same bytes.
    key_text: str | None = None
    keys_document: tuple[Any] | None = None
    if args.public_key_file is not None:
        data = _read_input_once(args, args.public_key_file, "--public-key-file")
        if isinstance(data, int):
            return data
        decoded = _decode_key_text(args, data, "--public-key-file")
        if isinstance(decoded, int):
            return decoded
        key_text = decoded.strip()
    else:
        loaded = _read_public_keys_document(args, args.public_keys_json)
        if not isinstance(loaded, tuple):
            return loaded
        keys_document = loaded

    file_path = str(args.file)
    failed = check_export_contents(export)
    if failed is not None:
        print(
            format_regulatory_export_result(failed, output_format=args.format, file_path=file_path)
        )
        return EXIT_FAIL

    key_material: Any
    if keys_document is not None:
        key_id = export["attestation_key_id"]
        try:
            published = select_public_key(keys_document[0], key_id)
        except ValueError as exc:
            print(
                format_error(
                    f"{exc}. Nothing was verified.",
                    output_format=args.format,
                    code="PUBLIC_KEYS_ERROR",
                    verdict="ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
        key_material, key_text = published, published.public_key
        supplied_via = "--public-keys-json"
        detail: str | None = (
            f"Key {key_id!r} was taken from the public-keys document as given; "
            "the document is not a pin."
        )
    else:
        key_material, supplied_via, detail = key_text, "--public-key-file", None

    key_source = _caller_key_source(args, key_text, supplied_via, detail=detail, pin_required=True)
    if isinstance(key_source, int):
        return key_source

    try:
        result = verify_regulatory_export(export, public_key=key_material)
    except CryptoUnavailableError:
        raise
    except VerificationError as exc:
        print(
            format_error(
                f"The {supplied_via} key cannot be used: {exc.message}. Nothing was verified.",
                output_format=args.format,
                code="KEY_LOAD_ERROR",
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    print(
        attach_key_source(
            format_regulatory_export_result(result, output_format=args.format, file_path=file_path),
            key_source,
            args.format,
        )
    )
    if result.verdict == VERIFIED:
        return EXIT_PASS
    if result.verdict == VERIFIED_LIMITED:
        _note_limitations(args, *result.limitations)
        return EXIT_WARN
    return EXIT_FAIL


def cmd_package_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify package verify <file> --public-key <key> --key-id <id>

    A package that passes every step of docs/evidence-package-v1.md section 9
    is VERIFIED (exit 0) under a key pinned with --expect-fingerprint, and
    VERIFIED_LIMITED (key_not_pinned, exit 1) under a key that is not. A
    package that fails a step is FAILED (exit 2). A missing or unreadable
    file, or a key that cannot be used, is ERROR (exit 3), and a missing
    crypto extra is NOT_VERIFIED (exit 3).
    """
    from specora_verify.errors import CryptoUnavailableError, VerificationError
    from specora_verify.evidence_package import verify_evidence_package
    from specora_verify.key_source import attach_key_source
    from specora_verify.output import format_evidence_package_result
    from specora_verify.signature import require_crypto
    from specora_verify.validators.bundle import DEFAULT_MAX_UNCOMPRESSED_BYTES

    def error(message: str, code: str) -> int:
        print(
            format_error(
                f"{message}. Nothing was verified.",
                output_format=args.format,
                code=code,
                verdict="ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if not args.key_id:
        return error("--key-id is empty; give the key id that came with the key", "USAGE_ERROR")
    limit = args.max_uncompressed_bytes
    if limit is None:
        limit = DEFAULT_MAX_UNCOMPRESSED_BYTES
    elif limit < 1:
        return error(
            f"--max-uncompressed-bytes must be a positive number of bytes, got {limit}",
            "USAGE_ERROR",
        )
    if not args.file.exists():
        return error(f"File not found: {args.file}", "FILE_NOT_FOUND")
    if not args.file.is_file():
        return error(
            f"{args.file} is not a regular file; package verify takes an evidence package "
            ".zip file",
            "USAGE_ERROR",
        )

    # A missing crypto extra is NOT_VERIFIED before any input is judged.
    require_crypto()

    key_data = _read_input_once(args, args.public_key, "--public-key")
    if isinstance(key_data, int):
        return key_data
    if b"PRIVATE KEY" in key_data:
        return error(
            "The --public-key file holds a private key. Give this command the public key only",
            "KEY_LOAD_ERROR",
        )
    key_source = _caller_key_source(args, key_data, "--public-key", pin_required=True)
    if isinstance(key_source, int):
        return key_source

    try:
        result = verify_evidence_package(
            args.file,
            public_key=key_data,
            key_id=args.key_id,
            max_uncompressed_bytes=limit,
        )
    except CryptoUnavailableError:
        raise
    except VerificationError as exc:
        return error(f"The --public-key key cannot be used: {exc.message}", "KEY_LOAD_ERROR")
    except OSError as exc:
        return error(f"Cannot read {args.file}: {exc.strerror or exc}", "FILE_READ_ERROR")

    print(
        attach_key_source(
            format_evidence_package_result(
                result, output_format=args.format, file_path=str(args.file)
            ),
            key_source,
            args.format,
        )
    )
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_anchor_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify anchor vectors verify"""
    result = verify_anchor_vectors(args.vectors_dir)
    print(format_anchor_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_anchor_hash(args: argparse.Namespace) -> int:
    """Handle: specora-verify anchor hash <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    hash_value = compute_manifest_hash(payload)
    print(format_hash_result(hash_value, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


def cmd_anchor_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify anchor verify <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = validate_anchor_payload(payload, expected_hash=args.expected)
    print(format_anchor_result(result, output_format=args.format, file_path=str(args.file)))
    if not result.valid:
        return EXIT_FAIL
    return _structure_only_exit(args, args.expected is not None, "--expected")


def cmd_receipt_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify receipt vectors verify"""
    result = verify_receipt_vectors(args.vectors_dir)
    print(format_receipt_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_receipt_hash(args: argparse.Namespace) -> int:
    """Handle: specora-verify receipt hash <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    hash_value = compute_manifest_hash(payload)
    print(format_hash_result(hash_value, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


def cmd_receipt_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify receipt verify <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = validate_receipt(payload, expected_hash=args.expected)
    print(format_receipt_result(result, output_format=args.format, file_path=str(args.file)))
    if not result.valid:
        return EXIT_FAIL
    from specora_verify.verdict import LIMIT_SIGNATURES_NOT_CHECKED

    # The receipt's receipt_signature is only checked to be present; this
    # tool has no key for the anchor backend that made it.
    return _limited_pass(
        LIMIT_SIGNATURES_NOT_CHECKED,
        "receipt_signature is not verified (structure and hashes only)",
        args,
    )


def _limited_pass(limitation: str, reason: str, args: argparse.Namespace) -> int:
    """Report VERIFIED_LIMITED for a structurally valid input and return its exit code."""
    from specora_verify.verdict import VERIFIED_LIMITED, describe, exit_code_for

    _note_limitations(args, limitation)
    if args.format == "text":
        print(f"Verdict: {describe(VERIFIED_LIMITED, [limitation])} - {reason}", file=sys.stderr)
    return exit_code_for(VERIFIED_LIMITED)


def _is_empty_evidence_bundle(payload: Any) -> bool:
    """True for a canonical evidence bundle (metadata + records) with zero records."""
    return (
        isinstance(payload, dict)
        and isinstance(payload.get("metadata"), dict)
        and isinstance(payload.get("records"), list)
        and len(payload["records"]) == 0
    )


def cmd_verify_signature(args: argparse.Namespace) -> int:
    """Handle: specora-verify verify --artifact --signature --public-key"""
    # Check cryptography availability
    try:
        from specora_verify.signature import is_crypto_available, verify_signature

        if not is_crypto_available():
            print(
                format_error(
                    "Signature verification requires 'cryptography' package. "
                    "Install with: pip install specora-verify[crypto]",
                    output_format=args.format,
                    code="CRYPTO_MISSING",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
    except ImportError as e:
        print(
            format_error(f"Failed to import signature module: {e}", output_format=args.format),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load artifact
    payload = _load_json_file(args.artifact, args.format)
    if payload is None:
        return EXIT_ERROR

    if _is_empty_evidence_bundle(payload):
        from specora_verify.verdict import NO_EVIDENCE

        print(
            format_error(
                "Artifact is an evidence bundle with zero records; there is nothing "
                "to verify. A signature over an empty bundle proves no activity.",
                output_format=args.format,
                code="EMPTY_BUNDLE",
                verdict=NO_EVIDENCE,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL

    # Compute hash
    artifact_hash = compute_manifest_hash(payload)

    # Load signature
    if not args.signature.exists():
        print(
            format_error(f"Signature file not found: {args.signature}", output_format=args.format),
            file=sys.stderr,
        )
        return EXIT_ERROR

    signature_b64 = args.signature.read_text(encoding="utf-8").strip()

    # Load public key
    key_bytes = _read_input_once(args, args.public_key, "--public-key")
    if isinstance(key_bytes, int):
        return key_bytes
    decoded_key = _decode_key_text(args, key_bytes, "--public-key")
    if isinstance(decoded_key, int):
        return decoded_key
    public_key_data = decoded_key
    key_source = _caller_key_source(args, public_key_data, "--public-key")
    if isinstance(key_source, int):
        return key_source

    # Verify signature
    result = verify_signature(
        manifest_hash=artifact_hash,
        signature_b64=signature_b64,
        public_key=public_key_data,
    )

    # Check key trust if revocation list provided
    trust_result = None
    if hasattr(args, "revocation_list_data"):
        from specora_verify.fingerprint import derive_key_id
        from specora_verify.revocation import check_key_trust

        trust_result = check_key_trust(
            revocation_list=args.revocation_list_data,
            key_id=derive_key_id(result.key_fingerprint) if result.key_fingerprint else None,
            fingerprint=result.key_fingerprint,
            require_trusted_key=getattr(args, "require_trusted_key", False),
        )

    # Output result with trust info
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_signature_result(
                result,
                output_format=args.format,
                file_path=str(args.artifact),
                trust_result=trust_result,
            ),
            key_source,
            args.format,
        )
    )

    # Determine exit code
    if not result.valid:
        return EXIT_FAIL

    if trust_result and not trust_result.trusted:
        return EXIT_FAIL

    if trust_result and trust_result.warning:
        from specora_verify.revocation import KEY_STATUS_RETIRED
        from specora_verify.verdict import LIMIT_KEY_RETIRED, LIMIT_KEY_TRUST_UNKNOWN

        retired = trust_result.key_status == KEY_STATUS_RETIRED
        _note_limitations(args, LIMIT_KEY_RETIRED if retired else LIMIT_KEY_TRUST_UNKNOWN)
        return EXIT_WARN

    return EXIT_PASS


def cmd_verify_log(args: argparse.Namespace) -> int:
    """Handle: specora-verify verify-log --log <file> [--public-key <key.pem>]

    Verifies transparency chain integrity offline.

    Exit codes:
        0 (PASS): Chain valid and every entry signature checked (or
            --skip-signatures given, which the verdict still reports)
        1 (WARN): Chain integrity valid but no --public-key, so signatures
            were not checked
        2 (FAIL): Chain integrity violation, or zero entries
        3 (ERROR): File not found, parse error, cryptography missing, etc.
    """
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.validators.chain import verify_chain_file

    conflict = _conflicting_options(
        args, {"public_key": "--public-key", "skip_signatures": "--skip-signatures"}
    )
    if conflict is not None:
        return conflict

    # Verify log file exists
    if not args.log.exists():
        print(
            format_error(
                f"Log file not found: {args.log}",
                output_format=args.format,
                code="FILE_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Read the public key once: the pin and the signatures use the same bytes
    public_key_text = None
    if args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded, int):
            return decoded
        public_key_text = decoded

    verify_signatures = not getattr(args, "skip_signatures", False)
    key_source = None
    if public_key_text is not None and verify_signatures:
        key_source = _caller_key_source(
            args, public_key_text.encode("utf-8"), "--public-key", pin_required=True
        )
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key (without --skip-signatures)")
        if usage is not None:
            return usage

    # Verify chain
    result = verify_chain_file(
        path=args.log,
        public_key_data=public_key_text,
        verify_signatures=verify_signatures,
    )

    # Output result
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_chain_result(result, output_format=args.format, file_path=str(args.log)),
            key_source if result.signatures_checked else None,
            args.format,
        )
    )

    from specora_verify.validators.chain import SIG_CHECK_SKIPPED
    from specora_verify.verdict import exit_code_for

    # An explicit --skip-signatures accepts the limitation; a missing key does not.
    return exit_code_for(
        result.verdict,
        limitation_accepted=result.signature_check == SIG_CHECK_SKIPPED,
    )


def cmd_canonicalize(args: argparse.Namespace) -> int:
    """Handle: specora-verify canonicalize <file>"""
    payload = _load_json_file(args.file, args.format, require_object=False)
    if payload is None:
        return EXIT_ERROR

    canonical = canonical_json_str(payload)
    print(canonical)
    return EXIT_PASS


def cmd_key_info(args: argparse.Namespace) -> int:
    """Handle: specora-verify key-info --public-key"""
    # Check cryptography availability
    try:
        from specora_verify.signature import get_key_info, is_crypto_available

        if not is_crypto_available():
            print(
                format_error(
                    "Key info requires 'cryptography' package. "
                    "Install with: pip install specora-verify[crypto]",
                    output_format=args.format,
                    code="CRYPTO_MISSING",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
    except ImportError as e:
        print(
            format_error(f"Failed to import signature module: {e}", output_format=args.format),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load public key
    key_bytes = _read_input_once(args, args.public_key, "--public-key")
    if isinstance(key_bytes, int):
        return key_bytes
    decoded_key = _decode_key_text(args, key_bytes, "--public-key")
    if isinstance(decoded_key, int):
        return decoded_key
    public_key_data = decoded_key

    # Get key info
    info = get_key_info(public_key_data)

    print(format_key_info(info, output_format=args.format, file_path=str(args.public_key)))
    return EXIT_PASS if info.valid else EXIT_FAIL


def cmd_emit_receipt(args: argparse.Namespace) -> int:
    """Handle: specora-verify emit-receipt"""
    from specora_verify.receipt import generate_artifact_receipt, generate_bundle_receipt

    # Must have either artifact or manifest
    if not args.artifact and not args.manifest:
        print(
            format_error(
                "Must provide either --artifact or --manifest",
                output_format=args.format,
                code="MISSING_INPUT",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if args.artifact and args.manifest:
        print(
            format_error(
                "Cannot specify both --artifact and --manifest",
                output_format=args.format,
                code="INVALID_INPUT",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Every key or signature option given must be used.
    unused = None
    if args.manifest and args.signature:
        unused = "--signature is not used with --manifest (the manifest carries its signature)."
    elif args.artifact and args.signature and not args.public_key:
        unused = "--signature needs --public-key: the signature cannot be checked without it."
    elif args.artifact and args.public_key and not args.signature:
        unused = "--public-key needs --signature with --artifact: there is nothing to check."
    if unused is not None:
        print(format_error(unused, output_format=args.format, code="USAGE_ERROR"), file=sys.stderr)
        return EXIT_ERROR

    # A signature check that cannot run must stop here with NOT_VERIFIED,
    # not be recorded as a failed or skipped check.
    if args.public_key and (args.signature or args.manifest):
        from specora_verify.signature import require_crypto

        require_crypto()

    # Load signature if provided
    signature_b64 = None
    if args.signature:
        if not args.signature.exists():
            print(
                format_error(
                    f"Signature file not found: {args.signature}", output_format=args.format
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
        signature_b64 = args.signature.read_text(encoding="utf-8").strip()

    # Load public key if provided
    public_key_data = None
    if args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded_key = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded_key, int):
            return decoded_key
        public_key_data = decoded_key

    key_source = None
    if public_key_data is not None:
        key_source = _caller_key_source(args, public_key_data, "--public-key")
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key")
        if usage is not None:
            return usage

    # Compute trust result if revocation list and public key provided. A
    # revocation check that cannot run or that errors is NOT_VERIFIED: it must
    # never be read as "not revoked", so no receipt is written.
    # With a key but no revocation list, key trust is unknown, as in verify:
    # the receipt says WARN and the exit code is 1, never a bare PASS.
    trust_result = None
    if public_key_data and not getattr(args, "revocation_list_data", None):
        from specora_verify.revocation import check_key_trust

        trust_result = check_key_trust(revocation_list=None)
    if hasattr(args, "revocation_list_data") and args.revocation_list_data and public_key_data:
        from specora_verify.signature import require_crypto

        require_crypto()
        try:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            from specora_verify.fingerprint import compute_key_fingerprint, derive_key_id
            from specora_verify.revocation import check_key_trust
            from specora_verify.signature import load_public_key

            pub_key = load_public_key(public_key_data)
            raw_bytes = pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
            fingerprint = compute_key_fingerprint(raw_bytes)
            key_id = derive_key_id(fingerprint)

            trust_result = check_key_trust(
                revocation_list=args.revocation_list_data,
                key_id=key_id,
                fingerprint=fingerprint,
                require_trusted_key=getattr(args, "require_trusted_key", False),
            )
        except Exception as exc:  # any failure here leaves revocation unknown
            from specora_verify.verdict import NOT_VERIFIED

            print(
                format_error(
                    f"Revocation check could not be completed ({type(exc).__name__}: "
                    f"{exc}). Revocation status is unknown, so no receipt was written.",
                    output_format=args.format,
                    code="REVOCATION_CHECK_ERROR",
                    verdict=NOT_VERIFIED,
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

    # Generate receipt based on input type
    if args.artifact:
        payload = _load_json_file(args.artifact, args.format)
        if payload is None:
            return EXIT_ERROR
        if _is_empty_evidence_bundle(payload):
            from specora_verify.verdict import NO_EVIDENCE

            print(
                format_error(
                    "Artifact is an evidence bundle with zero records; there is nothing "
                    "to verify, so no receipt was written.",
                    output_format=args.format,
                    code="EMPTY_BUNDLE",
                    verdict=NO_EVIDENCE,
                ),
                file=sys.stderr,
            )
            return EXIT_FAIL

        receipt = generate_artifact_receipt(
            artifact=payload,
            signature_b64=signature_b64,
            public_key_data=public_key_data,
            allow_hash_only=args.allow_hash_only,
            trust_result=trust_result,
        )
    else:
        payload = _load_json_file(args.manifest, args.format)
        if payload is None:
            return EXIT_ERROR

        receipt = generate_bundle_receipt(
            manifest=payload,
            public_key_data=public_key_data,
            trust_result=trust_result,
        )

    from specora_verify.output import record_result

    record_result(receipt.verification)  # for the text report's verdict line

    # Record that the key came from the caller, wherever the receipt used it.
    if key_source is not None and receipt.verification.public_key is not None:
        receipt.verification.public_key.key_source = key_source.to_dict()

    # Output receipt
    receipt_json = receipt.to_json(indent=2)
    _signals.hold()  # the receipt is final: written whole, never disowned

    if args.out:
        args.out.write_text(receipt_json, encoding="utf-8", newline="\n")
        if args.format == "text":
            print(f"Receipt written to: {args.out}")
            if receipt.verification.public_key is not None and key_source is not None:
                for line in key_source.text_lines():
                    print(line)
    else:
        print(receipt_json)

    # Determine exit code based on result
    if (
        receipt.verification.result == "WARN"
        and receipt.verification.signature is None
        and args.artifact
        and args.allow_hash_only
    ):
        # Hash-only receipt: the limitation is accepted by --allow-hash-only
        # (exit 0), and the receipt and this line both name it.
        from specora_verify.verdict import LIMIT_SIGNATURES_NOT_CHECKED, VERIFIED_LIMITED, describe

        if args.format == "text":
            print(
                f"Verdict: {describe(VERIFIED_LIMITED, [LIMIT_SIGNATURES_NOT_CHECKED])}"
                " - hash-only receipt (--allow-hash-only)",
                file=sys.stderr,
            )
        else:
            print(
                json.dumps(
                    {"verdict": VERIFIED_LIMITED, "limitations": [LIMIT_SIGNATURES_NOT_CHECKED]}
                ),
                file=sys.stderr,
            )
        return EXIT_PASS
    if receipt.verification.result == "PASS":
        return EXIT_PASS
    elif receipt.verification.result == "WARN":
        return EXIT_WARN
    else:
        return EXIT_FAIL


def cmd_certify_scaffold(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify scaffold --tier --name --version [--out]"""
    from specora_verify.scaffold import generate_scaffold

    result = generate_scaffold(
        output_dir=args.out,
        tier=args.tier,
        name=args.name,
        version=args.platform_version,
        vendor_id=args.vendor_id,
        force=args.force,
    )

    if args.format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    else:
        if result.success:
            print("============================================================")
            print("SPECORA CERTIFICATION BUNDLE SCAFFOLD")
            print("============================================================")
            print(f"Tier:       {result.tier}")
            print(f"Platform:   {result.name} v{result.version}")
            print(f"Output:     {result.output_dir}")
            print("============================================================")
            print("")
            print("Files created:")
            for f in result.files_created:
                print(f"  - {f}")
            print("")
            if result.warnings:
                print("Warnings:")
                for w in result.warnings:
                    print(f"  - {w}")
                print("")
            print("Next steps:")
            print("  1. Update manifest files with your actual data")
            print("  2. Run: specora-verify vectors verify")
            print(
                f"  3. Run: specora-verify certify check --tier {result.tier} "
                f"--bundle {result.output_dir}"
            )
            print(f"  4. See {result.output_dir}/INSTRUCTIONS.md for details")
            print("============================================================")
        else:
            print("ERROR: Scaffold generation failed", file=sys.stderr)
            for e in result.errors:
                print(f"  - {e}", file=sys.stderr)

    return EXIT_PASS if result.success else EXIT_ERROR


def cmd_certify_check(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify check --tier <tier> --bundle <path>"""
    if not args.bundle.exists():
        print(
            format_error(
                f"Bundle directory not found: {args.bundle}",
                output_format=args.format,
                code="BUNDLE_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    from specora_verify.verdict import exit_code_for

    result = check_certification_bundle(args.bundle, args.tier)
    print(format_certification_check_result(result, output_format=args.format))
    return exit_code_for(
        result.verdict,
        limitation_accepted=getattr(args, "allow_unverified_requirements", False),
    )


def cmd_certify_attest(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify attest --tier <tier> --bundle <path> --out <file>"""
    if not args.bundle.exists():
        print(
            format_error(
                f"Bundle directory not found: {args.bundle}",
                output_format=args.format,
                code="BUNDLE_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    attestation = generate_attestation(
        bundle_path=args.bundle,
        tier=args.tier,
        issued_at=args.issued_at,
        integration_name=args.integration_name,
        integration_version=args.integration_version,
        vendor_id=args.vendor_id,
        proof_surface_url=args.proof_surface_url,
        specora_verify_version=__version__,
    )

    # Write attestation
    attestation_json = json.dumps(attestation, indent=2, sort_keys=True)
    _signals.hold()  # the attestation is final: written whole, never disowned
    args.out.write_text(attestation_json, encoding="utf-8", newline="\n")

    from specora_verify.verdict import describe, exit_code_for

    check = check_certification_bundle(args.bundle, args.tier)
    if args.format == "text":
        from specora_verify.canonical import canonical_json_bytes
        from specora_verify.hash import sha256_hex

        attestation_hash = sha256_hex(canonical_json_bytes(attestation))
        print(f"Attestation written to: {args.out}")
        print(f"Attestation hash: {attestation_hash}")
        print(f"Bundle check:     {describe(check.verdict, check.limitations)}")
        print(
            "Requirements met: 0 (this tool does not test requirements; the "
            "attestation lists them as missing)"
        )
        print(
            "Draft: certify verify reports this attestation FAILED until the issuer "
            "records the requirements it tested, sets integration.vendor_id and "
            "verified_by.node_verifier_commit, and signs it."
        )
    else:
        print(attestation_json)

    return exit_code_for(check.verdict)


def cmd_certify_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify vectors verify"""
    result = verify_certification_vectors(args.vectors_dir)
    print(format_certification_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_certify_hash(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify hash <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    hash_value = compute_manifest_hash(payload)
    print(format_hash_result(hash_value, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


def cmd_certify_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify certify verify <file>"""
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    from specora_verify.validators.certification import check_attestation_evidence
    from specora_verify.verdict import (
        FAILED,
        LIMIT_EVIDENCE_NOT_CHECKED,
        LIMIT_SIGNATURES_NOT_CHECKED,
        VERIFIED,
        VERIFIED_LIMITED,
        exit_code_for,
    )

    bundle = getattr(args, "bundle", None)
    if bundle is not None and not bundle.is_dir():
        print(
            format_error(
                f"Bundle directory not found: {bundle}",
                output_format=args.format,
                code="DIRECTORY_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    signature_path = getattr(args, "signature", None)
    public_key_path = getattr(args, "public_key", None)
    if (signature_path is None) != (public_key_path is None):
        print(
            format_error(
                "--signature and --public-key must be given together: a signature "
                "cannot be checked without the key, and a key alone checks nothing.",
                output_format=args.format,
                code="USAGE",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    if signature_path is None:
        usage = _expect_fingerprint_without_key(args, "--public-key")
        if usage is not None:
            return usage
    # The key file is read once, later, by _read_input_once (it may be a pipe).
    for option, path in (("--signature", signature_path),):
        if path is not None and not path.is_file():
            print(
                format_error(
                    f"File given with {option} not found: {path}",
                    output_format=args.format,
                    code="FILE_NOT_FOUND",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

    result = validate_attestation(payload, expected_hash=args.expected)
    if bundle is not None:
        problems = check_attestation_evidence(payload, bundle)
        result.evidence_checked = not problems
        if problems:
            result.valid = False
            result.errors.extend(problems)

    key_source = None
    if signature_path is not None and public_key_path is not None:
        from specora_verify.signature import verify_signature

        key_bytes = _read_input_once(args, public_key_path, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded_key = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded_key, int):
            return decoded_key
        public_key_data = decoded_key
        key_source = _caller_key_source(args, public_key_data, "--public-key", pin_required=True)
        if isinstance(key_source, int):
            return key_source
        sig_result = verify_signature(
            manifest_hash=result.computed_hash or "",
            signature_b64=signature_path.read_text(encoding="utf-8").strip(),
            public_key=public_key_data,
        )
        result.signature_checked = sig_result.valid
        if not sig_result.valid:
            result.valid = False
            result.errors.extend(sig_result.errors or ["Signature verification failed"])

    if not result.valid:
        result.verdict = FAILED
    elif result.evidence_checked and result.signature_checked:
        result.verdict = VERIFIED
    else:
        result.verdict = VERIFIED_LIMITED
        if not result.signature_checked:
            result.limitations.append(LIMIT_SIGNATURES_NOT_CHECKED)
        if not result.evidence_checked:
            result.limitations.append(LIMIT_EVIDENCE_NOT_CHECKED)

    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_certification_attestation_result(
                result, output_format=args.format, file_path=str(args.file)
            ),
            key_source if result.signature_checked else None,
            args.format,
        )
    )
    return exit_code_for(result.verdict)


def cmd_verify_external_anchor(args: argparse.Namespace) -> int:
    """Handle: specora-verify verify-external-anchor <file>"""
    from specora_verify.output import format_external_anchor_result
    from specora_verify.validators.external_anchor import verify_external_anchor_file

    conflict = _conflicting_options(
        args, {"public_key": "--public-key", "skip_signature": "--skip-signature"}
    )
    if conflict is not None:
        return conflict

    ci_error = _check_skip_signature_in_ci(args, flag_name="--skip-signature")
    if ci_error is not None:
        return ci_error

    # Verify file exists
    if not args.file.exists():
        print(
            format_error(
                f"Anchor file not found: {args.file}",
                output_format=args.format,
                code="FILE_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Read the public key once: the pin and the signatures use the same bytes
    public_key_text = None
    if hasattr(args, "public_key") and args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded, int):
            return decoded
        public_key_text = decoded

    verify_signature = not getattr(args, "skip_signature", False)
    key_source = None
    if public_key_text is not None and verify_signature:
        key_source = _caller_key_source(
            args, public_key_text.encode("utf-8"), "--public-key", pin_required=True
        )
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key (without --skip-signature)")
        if usage is not None:
            return usage

    # Verify anchor
    result = verify_external_anchor_file(
        path=args.file,
        public_key_data=public_key_text,
        verify_signature=verify_signature,
        expected_anchor_key_id=getattr(args, "expect_anchor_key_id", None),
    )

    # Output result
    from specora_verify.key_source import attach_key_source

    print(
        _report_anchor_key_id(
            attach_key_source(
                format_external_anchor_result(
                    result, output_format=args.format, file_path=str(args.file)
                ),
                key_source if result.signature_checked else None,
                args.format,
            ),
            args,
        )
    )

    return _signed_result_exit_code(
        result.valid,
        signature_checked=result.signature_checked,
        skip_requested=not verify_signature,
        args=args,
        reason="no --public-key supplied",
    )


def cmd_verify_external_anchor_chain(args: argparse.Namespace) -> int:
    """Handle: specora-verify verify-external-anchor-chain <directory>"""
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    conflict = _conflicting_options(
        args, {"public_key": "--public-key", "skip_signatures": "--skip-signatures"}
    )
    if conflict is not None:
        return conflict

    from specora_verify.output import format_external_anchor_chain_result
    from specora_verify.validators.external_anchor import verify_external_anchor_chain_dir

    # Verify directory exists
    if not args.directory.exists():
        print(
            format_error(
                f"Directory not found: {args.directory}",
                output_format=args.format,
                code="DIRECTORY_NOT_FOUND",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    if not args.directory.is_dir():
        print(
            format_error(
                f"Not a directory: {args.directory}",
                output_format=args.format,
                code="NOT_A_DIRECTORY",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Read the public key once: the pin and the signatures use the same bytes
    public_key_text = None
    if hasattr(args, "public_key") and args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded, int):
            return decoded
        public_key_text = decoded

    verify_signatures = not getattr(args, "skip_signatures", False)
    key_source = None
    if public_key_text is not None and verify_signatures:
        key_source = _caller_key_source(
            args, public_key_text.encode("utf-8"), "--public-key", pin_required=True
        )
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(args, "--public-key (without --skip-signatures)")
        if usage is not None:
            return usage

    # Verify chain
    result = verify_external_anchor_chain_dir(
        directory=args.directory,
        public_key_data=public_key_text,
        verify_signatures=verify_signatures,
        expected_anchor_key_id=getattr(args, "expect_anchor_key_id", None),
    )

    # Output result
    from specora_verify.key_source import attach_key_source

    print(
        _report_anchor_key_id(
            attach_key_source(
                format_external_anchor_chain_result(
                    result, output_format=args.format, directory_path=str(args.directory)
                ),
                key_source if result.signatures_checked else None,
                args.format,
            ),
            args,
        )
    )

    all_checked = result.total_anchors > 0 and result.signatures_checked == result.total_anchors
    return _signed_result_exit_code(
        result.valid and result.total_anchors > 0,
        signature_checked=all_checked,
        skip_requested=not verify_signatures,
        args=args,
        reason="no --public-key supplied",
    )


# =============================================================================
# Mirror Commands
# =============================================================================


def _mirror_key(args: argparse.Namespace) -> tuple[bytes | None, Any] | int:
    """Read and check the mirror commands' --public-key.

    Returns (raw key bytes or None, key source or None), or an exit code.
    """
    public_key_path = getattr(args, "public_key", None)
    skip = getattr(args, "skip_signatures", False)
    if public_key_path is None:
        usage = _expect_fingerprint_without_key(args, "--public-key")
        if usage is not None:
            return usage
        return None, None
    if skip:
        print(
            format_error(
                "--public-key and --skip-signatures contradict each other: "
                "give a key to check signatures, or skip them, not both.",
                output_format=args.format,
                code="USAGE_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    key_data = _read_input_once(args, public_key_path, "--public-key")
    if isinstance(key_data, int):
        return key_data
    key_source = _caller_key_source(args, key_data, "--public-key", pin_required=True)
    if isinstance(key_source, int):
        return key_source
    try:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        from specora_verify.signature import load_public_key

        raw = load_public_key(key_data.decode("utf-8").strip()).public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
    except ImportError as exc:
        from specora_verify.errors import CryptoUnavailableError

        raise CryptoUnavailableError("Anchor signature verification") from exc
    except Exception as exc:  # unreadable key: no verdict
        print(
            format_error(
                f"Cannot load public key {public_key_path}: {exc}",
                output_format=args.format,
                code="KEY_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    return raw, key_source


def _mirror_verdict(
    result: Any,
    *,
    key_given: bool,
    skip_requested: bool,
) -> tuple[int, str | None]:
    """Set the verdict on a mirror result and return (exit code, message).

    The message, when set, is printed on stderr after the result.
    """
    from specora_verify.validators.mirror import MirrorStatus, status_to_exit_code
    from specora_verify.verdict import (
        ERROR,
        FAILED,
        LIMIT_SIGNATURES_NOT_CHECKED,
        NOT_VERIFIED,
        VERIFIED,
        VERIFIED_LIMITED,
        describe,
        exit_code_for,
    )

    if result.status == MirrorStatus.FAIL:
        result.verdict = FAILED
        return status_to_exit_code(result.status), None
    if result.status == MirrorStatus.ERROR:
        result.verdict = ERROR
        return status_to_exit_code(result.status), None
    if key_given and result.signatures_checked == 0:
        result.verdict = NOT_VERIFIED
        return EXIT_ERROR, (
            "NOT_VERIFIED: --public-key was given but no source carries a full "
            "anchor to check it against (a DNS TXT record holds only a hash prefix)."
        )
    if key_given:
        result.verdict = VERIFIED
        return status_to_exit_code(result.status), None
    result.verdict = VERIFIED_LIMITED
    result.limitations = [LIMIT_SIGNATURES_NOT_CHECKED]
    message = (
        f"Verdict: {describe(VERIFIED_LIMITED, result.limitations)} - no --public-key "
        "supplied; the sources were compared with each other but no anchor was "
        "authenticated."
    )
    if result.status == MirrorStatus.WARN:
        return status_to_exit_code(result.status), message
    return exit_code_for(VERIFIED_LIMITED, limitation_accepted=skip_requested), message


def _print_mirror_message(message: str | None, output_format: str) -> None:
    if message is None:
        return
    if output_format == "json":
        print(json.dumps({"message": message}), file=sys.stderr)
    else:
        print(message, file=sys.stderr)


def cmd_mirror_verify_latest(args: argparse.Namespace) -> int:
    """Handle: specora-verify mirror verify-latest

    Verifies the latest external anchor across multiple surfaces.
    """
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.output import format_mirror_result
    from specora_verify.validators.mirror import (
        MirrorSource,
        MirrorStatus,
        SourceResult,
        authenticate_anchors,
        check_anchor_hashes,
        create_mirror_receipt,
        verify_mirror_consistency,
    )

    key = _mirror_key(args)
    if isinstance(key, int):
        return key
    public_key_bytes, key_source = key

    source_results: dict[str, SourceResult] = {}

    # Offline mode: use local files
    if getattr(args, "offline", False):
        from specora_verify.fetchers.local import load_local_anchor, load_local_dns_txt

        if hasattr(args, "local_github") and args.local_github:
            source_results["github_release"] = load_local_anchor(
                args.local_github, MirrorSource.GITHUB_RELEASE
            )

        if hasattr(args, "local_s3") and args.local_s3:
            source_results["s3_versioned"] = load_local_anchor(
                args.local_s3, MirrorSource.S3_VERSIONED
            )

        if hasattr(args, "local_dns") and args.local_dns:
            source_results["dns_txt"] = load_local_dns_txt(args.local_dns)

    else:
        # Online mode: fetch from sources
        if hasattr(args, "github_repo") and args.github_repo:
            from specora_verify.fetchers.github import fetch_latest_github_anchor

            source_results["github_release"] = fetch_latest_github_anchor(args.github_repo)

        if hasattr(args, "s3_url") and args.s3_url:
            from specora_verify.fetchers.s3 import fetch_latest_s3_anchor

            source_results["s3_versioned"] = fetch_latest_s3_anchor(args.s3_url)

        if hasattr(args, "dns_fqdn") and args.dns_fqdn:
            from specora_verify.fetchers.dns import fetch_dns_txt_anchor

            source_results["dns_txt"] = fetch_dns_txt_anchor(args.dns_fqdn)

    # Check if we have any sources
    if not source_results:
        print(
            format_error(
                "No sources specified. Use --github-repo, --s3-url, or --dns-fqdn",
                output_format=args.format,
                code="NO_SOURCES",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Verify consistency
    quorum = getattr(args, "quorum", 2)
    if quorum < 1:
        print(
            format_error(
                f"--quorum must be at least 1, got {quorum}",
                output_format=args.format,
                code="INVALID_QUORUM",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    result = verify_mirror_consistency(source_results, quorum_required=quorum)

    if result.status != MirrorStatus.ERROR:
        hash_errors = check_anchor_hashes(
            list(source_results.items()), getattr(args, "expect_anchor_key_id", None)
        )
        if hash_errors:
            result.status = MirrorStatus.FAIL
            result.errors.extend(hash_errors)

    if public_key_bytes is not None and result.status != MirrorStatus.ERROR:
        checked, auth_errors = authenticate_anchors(list(source_results.items()), public_key_bytes)
        result.signatures_checked = checked
        if auth_errors:
            result.status = MirrorStatus.FAIL
            result.errors.extend(auth_errors)

    exit_code, message = _mirror_verdict(
        result,
        key_given=public_key_bytes is not None,
        skip_requested=getattr(args, "skip_signatures", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        _report_anchor_key_id(
            attach_key_source(
                format_mirror_result(result, output_format=args.format),
                key_source if result.signatures_checked else None,
                args.format,
            ),
            args,
        )
    )
    _print_mirror_message(message, args.format)

    # Emit receipt if requested. main() writes it once the final verdict,
    # after the key pin rule, is known, so it matches the exit code.
    if getattr(args, "emit_receipt", None):
        from specora_verify import __version__

        receipt = create_mirror_receipt(
            result,
            verifier_version=__version__,
            public_key_fingerprint=key_source.fingerprint if key_source else None,
        )
        _queue_receipt(
            args, receipt.to_dict(), verdict=result.verdict, limitations=result.limitations
        )

    return exit_code


def cmd_mirror_verify_anchors(args: argparse.Namespace) -> int:
    """Handle: specora-verify mirror verify-anchors --since <date>

    Verifies anchor history across surfaces starting from a given date.
    Supports both online (fetching from sources) and offline (local directory) modes.
    """
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from datetime import datetime

    from specora_verify.output import format_anchor_chain_result
    from specora_verify.validators.mirror import (
        MirrorSource,
        MirrorStatus,
        SourceResult,
        authenticate_anchors,
        check_anchor_hashes,
        create_anchor_chain_receipt,
        verify_anchor_chain,
    )

    key = _mirror_key(args)
    if isinstance(key, int):
        return key
    public_key_bytes, key_source = key

    # Parse since date
    since_str = getattr(args, "since", None)
    if not since_str:
        print(
            format_error(
                "--since date is required",
                output_format=args.format,
                code="MISSING_SINCE",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Validate date format (we use string comparison for simplicity)
    try:
        # Normalize to YYYY-MM-DD prefix for string comparison
        for fmt in ["%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"]:
            try:
                parsed = datetime.strptime(since_str, fmt)
                since_date_str = parsed.strftime("%Y-%m-%d")
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"Could not parse date: {since_str}")
    except ValueError as e:
        print(
            format_error(str(e), output_format=args.format, code="INVALID_DATE"),
            file=sys.stderr,
        )
        return EXIT_ERROR

    anchors_by_source: dict[str, list[SourceResult]] = {}
    quorum = getattr(args, "quorum", 2)
    if quorum < 1:
        print(
            format_error(
                f"--quorum must be at least 1, got {quorum}",
                output_format=args.format,
                code="INVALID_QUORUM",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Offline mode: load anchors from local directories
    if getattr(args, "offline", False):
        from specora_verify.fetchers.local import load_local_anchor

        # Load from local directories specified
        local_github_dir = getattr(args, "local_github_dir", None)
        local_s3_dir = getattr(args, "local_s3_dir", None)

        if not local_github_dir and not local_s3_dir:
            print(
                format_error(
                    "Offline mode requires --local-github-dir or --local-s3-dir",
                    output_format=args.format,
                    code="MISSING_LOCAL_DIRS",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

        # Load anchors from local directories. A file that cannot be read as
        # an anchor is reported, never skipped: a gap could hide a bad anchor.
        load_errors: list[str] = []

        def _load_dir(directory: Path, source: MirrorSource, name: str) -> None:
            if not directory.is_dir():
                load_errors.append(f"{directory}: not a directory")
                return
            anchors = []
            for anchor_file in sorted(directory.glob("*.json")):
                result = load_local_anchor(anchor_file, source)
                if not (result.reachable and result.anchor_data):
                    load_errors.append(f"{anchor_file.name}: {result.error or 'unreadable'}")
                    continue
                index = result.chain_head_index
                if not isinstance(index, int) or isinstance(index, bool):
                    load_errors.append(f"{anchor_file.name}: chain_head_index is not an integer")
                    continue
                # Filter by date if timestamp available
                timestamp = result.anchor_data.get("timestamp", "")
                if not isinstance(timestamp, str):
                    load_errors.append(f"{anchor_file.name}: timestamp is not a string")
                    continue
                if timestamp >= since_date_str or not timestamp:
                    anchors.append(result)
            if anchors:
                anchors_by_source[name] = anchors

        if local_github_dir:
            _load_dir(Path(local_github_dir), MirrorSource.GITHUB_RELEASE, "github_release")
        if local_s3_dir:
            _load_dir(Path(local_s3_dir), MirrorSource.S3_VERSIONED, "s3_versioned")

        if load_errors:
            from specora_verify.verdict import FAILED

            print(
                format_error(
                    "Some anchor files could not be loaded; nothing was verified: "
                    + "; ".join(load_errors),
                    output_format=args.format,
                    code="ANCHOR_LOAD_ERROR",
                    verdict=FAILED,
                ),
                file=sys.stderr,
            )
            return EXIT_FAIL

    else:
        # Online mode: fetch from remote sources
        # Note: This requires listing capabilities which may not be available
        # For now, provide a helpful message about using offline mode
        github_repo = getattr(args, "github_repo", None)
        s3_prefix = getattr(args, "s3_prefix", None)

        if not github_repo and not s3_prefix:
            print(
                format_error(
                    "Online mode requires --github-repo or --s3-prefix",
                    output_format=args.format,
                    code="MISSING_SOURCES",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

        # For online mode, we would need to:
        # 1. List releases from GitHub
        # 2. List objects from S3
        # 3. Fetch each anchor
        # This is complex and rate-limited, so for v1 we require offline mode
        print(
            format_error(
                "Online verify-anchors requires listing many objects and is rate-limited. "
                "For now, use offline mode: download anchors locally first, then use "
                "--offline --local-github-dir <dir> --local-s3-dir <dir>",
                output_format=args.format,
                code="ONLINE_NOT_SUPPORTED",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Check if we have any anchors
    if not anchors_by_source:
        from specora_verify.verdict import NO_EVIDENCE

        print(
            format_error(
                f"No anchors found since {since_str}; nothing was verified.",
                output_format=args.format,
                code="NO_ANCHORS",
                verdict=NO_EVIDENCE,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL

    # Verify anchor chain
    chain_result = verify_anchor_chain(
        anchors_by_source,
        quorum_required=quorum,
        verify_linkage=True,
    )

    labelled = [
        (f"{name} #{r.chain_head_index}", r)
        for name, results in anchors_by_source.items()
        for r in results
    ]
    if chain_result.status != MirrorStatus.ERROR:
        hash_errors = check_anchor_hashes(labelled, getattr(args, "expect_anchor_key_id", None))
        if hash_errors:
            chain_result.status = MirrorStatus.FAIL
            chain_result.errors.extend(hash_errors)

    if public_key_bytes is not None and chain_result.status != MirrorStatus.ERROR:
        checked, auth_errors = authenticate_anchors(labelled, public_key_bytes)
        chain_result.signatures_checked = checked
        if auth_errors:
            chain_result.status = MirrorStatus.FAIL
            chain_result.errors.extend(auth_errors)

    exit_code, message = _mirror_verdict(
        chain_result,
        key_given=public_key_bytes is not None,
        skip_requested=getattr(args, "skip_signatures", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        _report_anchor_key_id(
            attach_key_source(
                format_anchor_chain_result(chain_result, output_format=args.format),
                key_source if chain_result.signatures_checked else None,
                args.format,
            ),
            args,
        )
    )
    _print_mirror_message(message, args.format)

    # Emit receipt if requested. main() writes it once the final verdict,
    # after the key pin rule, is known, so it matches the exit code.
    if getattr(args, "emit_receipt", None):
        from specora_verify import __version__

        receipt = create_anchor_chain_receipt(
            chain_result,
            verifier_version=__version__,
            public_key_fingerprint=key_source.fingerprint if key_source else None,
        )
        _queue_receipt(
            args,
            receipt.to_dict(),
            verdict=chain_result.verdict,
            limitations=chain_result.limitations,
        )

    return exit_code


# =============================================================================
# Witness Command Handlers
# =============================================================================


def cmd_witness_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify witness verify <statement.json>

    Validates a single witness statement structure and optionally verifies
    the signature against a witness registry.
    """
    # Block skip_signature in CI mode
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.fetchers.witness import load_local_witness_statement
    from specora_verify.output import format_witness_statement_result
    from specora_verify.validators.witness import (
        load_witness_registry_data,
        validate_witness_statement,
    )

    # Load witness statement
    fetch_result = load_local_witness_statement(args.statement)
    if not fetch_result.success:
        print(
            format_error(
                fetch_result.error or f"Failed to load statement: {args.statement}",
                output_format=args.format,
                code="STATEMENT_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    statement = fetch_result.statement
    if statement is None:
        print(
            format_error(
                f"Loaded statement is empty: {args.statement}",
                output_format=args.format,
                code="STATEMENT_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load registry if provided
    registry = None
    registry_source = None
    if hasattr(args, "registry") and args.registry:
        registry_data = _read_input_once(
            args, args.registry, "--registry", code="REGISTRY_LOAD_ERROR"
        )
        if isinstance(registry_data, int):
            return registry_data
        registry_source = _registry_key_source(args, registry_data)
        if isinstance(registry_source, int):
            return registry_source
        try:
            registry = load_witness_registry_data(registry_data)
        except Exception as e:
            print(
                format_error(
                    f"Failed to load registry: {e}",
                    output_format=args.format,
                    code="REGISTRY_LOAD_ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
    else:
        usage = _expect_registry_without_registry(args)
        if usage is not None:
            return usage

    # Load anchor for hash comparison if provided
    expected_anchor_hash = None
    if getattr(args, "anchor", None):
        expected_anchor_hash = _expected_anchor_hash(args)
        if expected_anchor_hash is None:
            return EXIT_ERROR

    # Validate statement
    result = validate_witness_statement(
        statement=statement,
        registry=registry,
        expected_anchor_hash=expected_anchor_hash,
        skip_signature=getattr(args, "skip_signature", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_witness_statement_result(
                result,
                output_format=args.format,
                file_path=str(args.statement),
            ),
            registry_source,
            args.format,
        )
    )

    return _signed_result_exit_code(
        result.valid,
        signature_checked=result.signature_valid,
        skip_requested=getattr(args, "skip_signature", False),
        args=args,
        reason="no --registry supplied",
    )


def _signed_result_exit_code(
    valid: bool,
    *,
    signature_checked: bool,
    skip_requested: bool,
    args: argparse.Namespace,
    reason: str,
) -> int:
    """Exit code for a single signed object whose other checks are done.

    A passing result whose signature was not checked is VERIFIED_LIMITED:
    exit 1, or exit 0 only when the caller explicitly asked to skip it.
    """
    from specora_verify.verdict import (
        FAILED,
        LIMIT_SIGNATURES_NOT_CHECKED,
        VERIFIED,
        VERIFIED_LIMITED,
        describe,
        exit_code_for,
    )

    if not valid:
        verdict = FAILED
    elif signature_checked:
        verdict = VERIFIED
    else:
        verdict = VERIFIED_LIMITED
        _note_limitations(args, LIMIT_SIGNATURES_NOT_CHECKED)
        if args.format == "text":
            print(
                f"Verdict: {describe(verdict, [LIMIT_SIGNATURES_NOT_CHECKED])} - {reason}",
                file=sys.stderr,
            )
    return exit_code_for(verdict, limitation_accepted=skip_requested)


def cmd_witness_verify_network(args: argparse.Namespace) -> int:
    """Handle: specora-verify witness verify-network

    Verifies multiple witness statements achieve quorum consensus.
    """
    # Block skip_signature in CI mode
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.fetchers.witness import load_local_witness_statements_dir
    from specora_verify.output import format_witness_quorum_result
    from specora_verify.validators.witness import (
        create_witness_receipt,
        load_witness_registry_data,
        verify_witness_quorum,
        witness_status_to_exit_code,
    )

    # Load registry: one read, hashed for the pin and parsed for the keys
    registry_data = _read_input_once(args, args.registry, "--registry", code="REGISTRY_LOAD_ERROR")
    if isinstance(registry_data, int):
        return registry_data
    registry_source = _registry_key_source(args, registry_data)
    if isinstance(registry_source, int):
        return registry_source
    try:
        registry = load_witness_registry_data(registry_data)
    except Exception as e:
        print(
            format_error(
                f"Failed to load registry: {e}",
                output_format=args.format,
                code="REGISTRY_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load statements from directory
    fetch_results = load_local_witness_statements_dir(args.statements_dir)
    load_failures = [r for r in fetch_results if not r.success or not r.statement]
    if load_failures and any(r.success or r.statement for r in fetch_results):
        # Every statement file in the directory must load; one that does not
        # is not silently left out of the count.
        from specora_verify.verdict import FAILED

        print(
            format_error(
                "Witness statement file(s) could not be loaded: "
                + "; ".join(f"{r.source_path}: {r.error}" for r in load_failures),
                output_format=args.format,
                code="STATEMENT_LOAD_ERROR",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL
    statements = [r.statement for r in fetch_results if r.success and r.statement]

    if not statements:
        print(
            format_error(
                f"No valid witness statements found in: {args.statements_dir}",
                output_format=args.format,
                code="NO_STATEMENTS",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load anchor for hash comparison if provided
    expected_anchor_hash = None
    if getattr(args, "anchor", None):
        expected_anchor_hash = _expected_anchor_hash(args)
        if expected_anchor_hash is None:
            return EXIT_ERROR

    # Verify quorum
    quorum_required = getattr(args, "min_witnesses", 2)
    result = verify_witness_quorum(
        statements=statements,
        registry=registry,
        quorum_required=quorum_required,
        expected_anchor_hash=expected_anchor_hash,
        skip_signature=getattr(args, "skip_signature", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_witness_quorum_result(result, output_format=args.format),
            registry_source,
            args.format,
        )
    )

    # Emit receipt if requested. main() writes it once the final verdict,
    # after the key pin rule, is known, so it matches the exit code.
    if getattr(args, "emit_receipt", None):
        from specora_verify import __version__

        receipt = create_witness_receipt(
            result=result,
            registry=registry,
            verifier_version=__version__,
        )
        _queue_receipt(
            args,
            receipt.to_dict(),
            verdict=None,
            limitations=_skip_limitation(args),
            key_source=None if args.skip_signature else registry_source,
        )

    if getattr(args, "skip_signature", False) and result.status.value in ("pass", "warn"):
        from specora_verify.verdict import LIMIT_SIGNATURES_NOT_CHECKED, VERIFIED_LIMITED, describe

        if args.format == "text":
            print(
                f"Verdict: {describe(VERIFIED_LIMITED, [LIMIT_SIGNATURES_NOT_CHECKED])}"
                " - --dangerously-skip-signature given",
                file=sys.stderr,
            )
    if result.status.value == "warn":
        from specora_verify.verdict import LIMIT_WITNESSES_NOT_ALL_VALID

        _note_limitations(args, LIMIT_WITNESSES_NOT_ALL_VALID)
    return witness_status_to_exit_code(result.status)


def _expected_anchor_hash(args: argparse.Namespace) -> str | None:
    """Read anchor_hash from --anchor; print an error and return None if unusable."""
    anchor_data = _load_json_file(args.anchor, args.format)
    value = anchor_data.get("anchor_hash") if isinstance(anchor_data, dict) else None
    if isinstance(value, str) and value:
        return value
    if anchor_data is not None:
        print(
            format_error(
                f"--anchor file has no anchor_hash string: {args.anchor}",
                output_format=args.format,
                code="ANCHOR_ERROR",
            ),
            file=sys.stderr,
        )
    return None


def cmd_witness_registry_info(args: argparse.Namespace) -> int:
    """Handle: specora-verify witness registry-info

    Displays information about a witness registry.
    """
    from specora_verify.output import format_witness_registry_info
    from specora_verify.validators.witness import load_witness_registry_data

    registry_data = _read_input_once(args, args.registry, "--registry", code="REGISTRY_LOAD_ERROR")
    if isinstance(registry_data, int):
        return registry_data
    try:
        registry = load_witness_registry_data(registry_data)
    except Exception as e:
        print(
            format_error(
                f"Failed to load registry: {e}",
                output_format=args.format,
                code="REGISTRY_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    print(format_witness_registry_info(registry, output_format=args.format))
    return EXIT_PASS


# =============================================================================
# Registry Snapshot Commands
# =============================================================================


def cmd_registry_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify registry verify

    Verifies a single registry snapshot signature and structure.
    """
    conflict = _conflicting_options(
        args, {"public_key": "--public-key", "skip_signature": "--dangerously-skip-signature"}
    )
    if conflict is not None:
        return conflict

    # Block skip_signature in CI mode
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.output import format_registry_snapshot_result
    from specora_verify.validators.registry import (
        create_registry_receipt,
        load_registry_snapshot,
        validate_registry_snapshot,
    )

    # Load snapshot
    try:
        snapshot = load_registry_snapshot(args.snapshot)
    except Exception as e:
        print(
            format_error(
                f"Failed to load snapshot: {e}",
                output_format=args.format,
                code="SNAPSHOT_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load public key if provided
    public_key = None
    if hasattr(args, "public_key") and args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded_key = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded_key, int):
            return decoded_key
        public_key = decoded_key.strip()

    key_source = None
    if public_key is not None and not getattr(args, "skip_signature", False):
        key_source = _caller_key_source(args, public_key, "--public-key", pin_required=True)
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(
            args, "--public-key (without --dangerously-skip-signature)"
        )
        if usage is not None:
            return usage

    # Validate snapshot
    result = validate_registry_snapshot(
        snapshot=snapshot,
        public_key=public_key,
        key_format=getattr(args, "key_format", "pem"),
        skip_signature=getattr(args, "skip_signature", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_registry_snapshot_result(
                result,
                output_format=args.format,
                file_path=str(args.snapshot),
            ),
            key_source,
            args.format,
        )
    )

    # Emit receipt if requested. main() writes it once the final verdict,
    # after the key pin rule, is known, so it matches the exit code.
    if getattr(args, "emit_receipt", None):
        from specora_verify import __version__

        receipt = create_registry_receipt(
            result=result,
            verifier_version=__version__,
        )
        _queue_receipt(args, receipt.to_dict(), verdict=None, limitations=_skip_limitation(args))

    return _signed_result_exit_code(
        result.valid,
        signature_checked=result.signature_valid,
        skip_requested=getattr(args, "skip_signature", False),
        args=args,
        reason="no --public-key supplied",
    )


def cmd_registry_verify_chain(args: argparse.Namespace) -> int:
    """Handle: specora-verify registry verify-chain

    Verifies a chain of registry snapshots.
    """
    conflict = _conflicting_options(
        args, {"public_key": "--public-key", "skip_signature": "--dangerously-skip-signature"}
    )
    if conflict is not None:
        return conflict

    # Block skip_signature in CI mode
    ci_error = _check_skip_signature_in_ci(args)
    if ci_error is not None:
        return ci_error

    from specora_verify.fetchers.registry import load_registry_snapshots_sorted
    from specora_verify.output import format_registry_chain_result
    from specora_verify.validators.registry import (
        create_registry_receipt,
        get_exit_code,
        verify_registry_chain,
    )

    # Load snapshots from directory
    snapshots, load_errors = load_registry_snapshots_sorted(args.snapshots_dir)

    # A file that cannot be read as a snapshot is never dropped silently: the
    # chain would be checked with a gap and could still pass.
    if load_errors:
        from specora_verify.verdict import FAILED

        print(
            format_error(
                "Some files in the snapshot directory could not be loaded; the chain "
                "was not checked: " + "; ".join(load_errors),
                output_format=args.format,
                code="SNAPSHOT_LOAD_ERROR",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL

    if not snapshots:
        print(
            format_error(
                f"No valid registry snapshots found in: {args.snapshots_dir}",
                output_format=args.format,
                code="NO_SNAPSHOTS",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Load public key if provided
    public_key = None
    if hasattr(args, "public_key") and args.public_key:
        key_bytes = _read_input_once(args, args.public_key, "--public-key")
        if isinstance(key_bytes, int):
            return key_bytes
        decoded_key = _decode_key_text(args, key_bytes, "--public-key")
        if isinstance(decoded_key, int):
            return decoded_key
        public_key = decoded_key.strip()

    key_source = None
    if public_key is not None and not getattr(args, "skip_signature", False):
        key_source = _caller_key_source(args, public_key, "--public-key", pin_required=True)
        if isinstance(key_source, int):
            return key_source
    else:
        usage = _expect_fingerprint_without_key(
            args, "--public-key (without --dangerously-skip-signature)"
        )
        if usage is not None:
            return usage

    # Verify chain
    result = verify_registry_chain(
        snapshots=snapshots,
        public_key=public_key,
        key_format=getattr(args, "key_format", "pem"),
        skip_signature=getattr(args, "skip_signature", False),
    )

    # Format and output
    from specora_verify.key_source import attach_key_source

    print(
        attach_key_source(
            format_registry_chain_result(result, output_format=args.format),
            key_source,
            args.format,
        )
    )

    # Emit receipt if requested. main() writes it once the final verdict,
    # after the key pin rule, is known, so it matches the exit code.
    if getattr(args, "emit_receipt", None):
        from specora_verify import __version__

        receipt = create_registry_receipt(
            result=result,
            verifier_version=__version__,
        )
        _queue_receipt(args, receipt.to_dict(), verdict=None, limitations=_skip_limitation(args))

    if getattr(args, "skip_signature", False) and result.status.value == "pass":
        # Every other check passed, but no signature was checked: say so,
        # as the other skip paths do. The skip flag accepts the limitation.
        return _signed_result_exit_code(
            True,
            signature_checked=False,
            skip_requested=True,
            args=args,
            reason="--dangerously-skip-signature",
        )
    if public_key is None and result.status.value == "warn":
        from specora_verify.verdict import LIMIT_SIGNATURES_NOT_CHECKED

        _note_limitations(args, LIMIT_SIGNATURES_NOT_CHECKED)
    return get_exit_code(result.status)


def cmd_registry_info(args: argparse.Namespace) -> int:
    """Handle: specora-verify registry info

    Displays information about a registry snapshot.
    """
    from specora_verify.output import format_registry_snapshot_info
    from specora_verify.validators.registry import load_registry_snapshot

    try:
        snapshot = load_registry_snapshot(args.snapshot)
    except Exception as e:
        print(
            format_error(
                f"Failed to load snapshot: {e}",
                output_format=args.format,
                code="SNAPSHOT_LOAD_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    print(format_registry_snapshot_info(snapshot, output_format=args.format))
    return EXIT_PASS


# =============================================================================
# STP command handlers
# =============================================================================


def cmd_stp_init(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp init

    Initialize STP integration scaffold.
    """
    result = generate_stp_scaffold(
        output_dir=args.out,
        runtime=args.runtime,
        org_id=args.org_id,
        force=args.force,
    )
    print(format_stp_init_result(result, output_format=args.format))
    return EXIT_PASS if result.success else EXIT_FAIL


def cmd_stp_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp verify <file>

    Verify STP message against protocol schema.
    """
    if args.check_seal and not getattr(args, "expected_seal", None):
        print(
            format_error(
                "--check-seal needs --expected-seal: a seal compared with nothing is not checked.",
                output_format=args.format,
                code="USAGE_ERROR",
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = validate_stp_message(
        payload,
        message_type=args.schema,
        strict=args.strict,
        check_seal=args.check_seal or bool(getattr(args, "expected_seal", None)),
        expected_seal=args.expected_seal if hasattr(args, "expected_seal") else None,
    )
    print(format_stp_verify_result(result, output_format=args.format, file_path=str(args.file)))
    if not result.valid:
        return EXIT_FAIL
    return _structure_only_exit(
        args, getattr(args, "expected_seal", None) is not None, "--expected-seal"
    )


def cmd_stp_simulate(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp simulate <file>

    Simulate STP governance decision locally.
    """
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    policy_path = args.policy
    if policy_path is None:
        # Try default policy location
        default_policy = Path(".specora-stp/policy.json")
        if default_policy.exists():
            policy_path = default_policy

    # A policy that cannot be read is an error, not a simulated block.
    policy_data = None
    if policy_path is not None:
        policy_data = _load_json_file(Path(policy_path), args.format)
        if policy_data is None:
            return EXIT_ERROR

    result = simulate_stp_decision(
        payload,
        policy_data=policy_data,
        trust_score=args.trust_score,
    )
    if policy_path is not None:
        result.policy_path = str(policy_path)
    print(format_stp_simulate_result(result, output_format=args.format))
    return EXIT_PASS


def cmd_stp_inspect(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp inspect <file>

    Inspect STP artifact details.
    """
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = inspect_stp_artifact(
        payload,
        show_seal=args.show_seal,
        show_chain=args.show_chain,
        show_canonical=args.show_canonical,
    )
    print(format_stp_inspect_result(result, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


def cmd_stp_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp vectors verify

    Verify STP golden test vectors.
    """
    from specora_verify.validators.stp import DEFAULT_STP_VECTORS_DIR
    from specora_verify.verdict import NOT_VERIFIED

    vectors_dir = args.vectors_dir or DEFAULT_STP_VECTORS_DIR
    if not Path(vectors_dir).is_dir():
        where = (
            "This release ships no STP message vectors"
            if args.vectors_dir is None
            else f"STP vectors directory not found: {vectors_dir}"
        )
        print(
            format_error(
                f"{where}; nothing was verified. Give --vectors-dir with a directory "
                "of STP vectors to check them.",
                output_format=args.format,
                code="NO_VECTORS",
                verdict=NOT_VERIFIED,
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    result = verify_stp_vectors(vectors_dir)
    print(format_stp_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def cmd_stp_hash(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp hash <file>

    Compute canonical SHA-256 hash of STP artifact.
    """
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    hash_value = compute_manifest_hash(payload)
    print(format_hash_result(hash_value, output_format=args.format, file_path=str(args.file)))
    return EXIT_PASS


# =============================================================================
# STP Certification Command Handlers
# =============================================================================


def cmd_stp_certify_scaffold(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp certify scaffold

    Generate STP certification bundle scaffold for a tier.
    """
    result = generate_stp_certification_scaffold(
        output_dir=args.out,
        tier=args.tier,
        adapter_name=args.adapter_name,
        adapter_version=args.adapter_version,
        vendor_name=args.vendor_name,
        force=args.force,
    )
    print(format_stp_certification_scaffold_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_ERROR


def cmd_stp_certify_check(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp certify check

    Check STP certification bundle against tier requirements.
    """
    from specora_verify.verdict import exit_code_for

    result = check_stp_certification_bundle(
        bundle_path=args.bundle,
        tier=args.tier,
    )
    print(format_stp_certification_check_result(result, output_format=args.format))
    return exit_code_for(
        result.verdict,
        limitation_accepted=getattr(args, "allow_unverified_requirements", False),
    )


def cmd_stp_certify_attest(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp certify attest

    Generate STP certification attestation for a bundle.
    """
    attestation = generate_stp_certification_attestation(
        bundle_path=args.bundle,
        tier=args.tier,
        issued_at=args.issued_at,
    )

    # Write attestation to output file
    _signals.hold()  # the attestation is final: written whole, never disowned
    try:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(attestation, indent=2), encoding="utf-8", newline="\n")
    except OSError as e:
        print(
            format_error(
                f"Failed to write attestation: {e}",
                output_format=args.format,
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Validate the generated attestation
    from specora_verify.validators.stp_certification import check_stp_certification_bundle
    from specora_verify.verdict import describe, exit_code_for

    result = validate_stp_certification_attestation(attestation)
    print(
        format_stp_certification_attestation_result(
            result, output_format=args.format, file_path=str(args.out)
        )
    )
    check = check_stp_certification_bundle(args.bundle, args.tier)
    if args.format == "text":
        print(f"Bundle check:     {describe(check.verdict, check.limitations)}")
        print(
            "Requirements met: 0 (this tool does not test requirements; the "
            "attestation lists them as missing, so it does not pass "
            "`stp certify verify`)"
        )
    if not result.valid:
        return EXIT_FAIL
    return exit_code_for(check.verdict)


def cmd_stp_certify_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp certify verify <file>

    Verify STP certification attestation structure.
    """
    payload = _load_json_file(args.file, args.format)
    if payload is None:
        return EXIT_ERROR

    result = validate_stp_certification_attestation(
        payload,
        expected_hash=getattr(args, "expected", None),
    )
    print(
        format_stp_certification_attestation_result(
            result, output_format=args.format, file_path=str(args.file)
        )
    )
    if not result.valid:
        return EXIT_FAIL
    from specora_verify.verdict import LIMIT_EVIDENCE_NOT_CHECKED

    # Structure only: the evidence hashes are not compared with any bundle.
    return _limited_pass(
        LIMIT_EVIDENCE_NOT_CHECKED,
        "structure only; the evidence hashes were not compared with any bundle",
        args,
    )


def cmd_stp_certify_vectors_verify(args: argparse.Namespace) -> int:
    """Handle: specora-verify stp certify vectors verify

    Verify STP certification golden test vectors.
    """
    vectors_dir = getattr(args, "vectors_dir", None)
    result = verify_stp_certification_vectors(vectors_dir)
    print(format_stp_certification_vectors_result(result, output_format=args.format))
    return EXIT_PASS if result.valid else EXIT_FAIL


def _execute(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Check the global options, run the command and settle its exit code.

    Returns the exit code after the key pin rule and before ``--ci`` mapping;
    a queued receipt has been written by then.
    """
    # Load revocation list if provided
    args.revocation_list_data = None
    if hasattr(args, "revocation_list") and args.revocation_list:
        try:
            from specora_verify.revocation import load_revocation_list

            args.revocation_list_data = load_revocation_list(args.revocation_list)
            for conflict in args.revocation_list_data.conflicts:
                print(f"Warning: {conflict}", file=sys.stderr)
        except Exception as e:
            print(
                format_error(
                    f"Failed to load revocation list: {e}",
                    output_format=args.format,
                    code="REVOCATION_LIST_ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR

    # Default require_trusted_key if not set
    if not hasattr(args, "require_trusted_key"):
        args.require_trusted_key = False

    trust_usage = _trust_option_usage_error(args)
    if trust_usage is not None:
        return trust_usage

    expected_usage = _expected_value_usage_error(args)
    if expected_usage is not None:
        return expected_usage

    file_usage = _file_option_usage_error(args)
    if file_usage is not None:
        return file_usage

    exit_code = _run_command(args, parser)
    exit_code = _unpinned_key_exit(args, exit_code)
    return _write_pending_receipt(args, exit_code)


def _finish_text(args: argparse.Namespace, captured: str, exit_code: int) -> str:
    """A verification command's text report, ending with the run's final verdict.

    The validator's own ``Verdict:`` line is dropped and replaced by one last
    line stating the verdict that agrees with the exit code (as the JSON
    document does), and when that verdict is not VERIFIED no ``Status:`` line
    says PASS on its own.
    """
    from specora_verify.output import RECORDED_ERROR_VERDICTS, RECORDED_RESULTS
    from specora_verify.verdict import VERIFIED, describe

    given: Any = None
    limitations: list[str] = []
    if RECORDED_RESULTS:
        first = RECORDED_RESULTS[0]
        given = first.get("verdict") if isinstance(first, dict) else getattr(first, "verdict", None)
        listed = (
            first.get("limitations")
            if isinstance(first, dict)
            else getattr(first, "limitations", None)
        )
        if isinstance(listed, (list, tuple)):
            limitations = [x for x in listed if isinstance(x, str)]
    if not isinstance(given, str) and RECORDED_ERROR_VERDICTS:
        given = RECORDED_ERROR_VERDICTS[0]
    verdict, limitations = _final_verdict(
        args,
        exit_code,
        given if isinstance(given, str) else None,
        limitations,
        getattr(args, "pin_key_source", None),
    )
    lines = captured.rstrip("\n").split("\n") if captured.strip() else []
    lines = [line for line in lines if not line.startswith("Verdict:")]
    if verdict != VERIFIED:
        lines = [
            re.sub(
                r"^(\s*(?:Status|verification|Result|Overall):\s+PASS\b.*?)\s*$",
                rf"\1, but the verdict is {verdict}",
                line,
                flags=re.IGNORECASE,
            )
            for line in lines
        ]
    lines.append(f"Verdict: {describe(verdict, limitations)}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> NoReturn:
    """Main entry point.

    SIGTERM and SIGHUP are handled like SIGINT for the run (see
    ``specora_verify._signals``); once a result is final the three are held
    until it has been printed.
    """
    _signals.install()
    try:
        _main(argv)
    finally:
        _signals.release()


def _main(argv: list[str] | None) -> NoReturn:
    """Parse, run one command and exit with its code."""
    parser = build_parser()
    words = sys.argv[1:] if argv is None else argv
    _Parser.json_requested = _asks_for_json(words)
    for word in words:
        name = word.partition("=")[0]
        if name != "--format" and len(name) > 3 and "--format".startswith(name):
            parser.error(f"{name} is not an option; options cannot be abbreviated, write --format")
    args = parser.parse_args(argv)

    # Default format attribute if not set
    if not hasattr(args, "format"):
        args.format = "text"

    # Default CI mode if not set
    if not hasattr(args, "ci"):
        args.ci = False

    capture = args.format == "json" and _command_path(args) in _VERDICT_COMMANDS
    text_capture = args.format == "text" and (
        _command_path(args) in _VERDICT_COMMANDS
        # emit-receipt prints a report only with --out; without it stdout is the receipt.
        or (_command_path(args) == "emit-receipt" and getattr(args, "out", None) is not None)
    )
    if text_capture:
        import contextlib
        import io

        from specora_verify.output import recording

        text_buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(text_buffer), recording():
                exit_code = _execute(args, parser)
            _signals.hold()
        except SystemExit as stop:
            _signals.hold()
            if not isinstance(stop.code, int):
                sys.stdout.write(text_buffer.getvalue())
                raise
            exit_code = stop.code
        except KeyboardInterrupt:
            _signals.hold()
            print(format_error(_INTERRUPTED, output_format="text", code="INTERRUPTED"),
                  file=sys.stderr)  # fmt: skip
            print("Verdict: ERROR")
            sys.exit(EXIT_ERROR)
        except BaseException:
            sys.stdout.write(text_buffer.getvalue())
            raise
        from specora_verify.output import RECORDED_ERROR_VERDICTS, RECORDED_RESULTS

        sys.stdout.write(_finish_text(args, text_buffer.getvalue(), exit_code))
        RECORDED_RESULTS.clear()
        RECORDED_ERROR_VERDICTS.clear()
    elif capture:
        import contextlib
        import io

        buffer = io.StringIO()
        err_buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(err_buffer):
                exit_code = _execute(args, parser)
            _signals.hold()
        except KeyboardInterrupt:
            _signals.hold()
            # Interrupted (SIGINT, SIGTERM or SIGHUP): still one JSON document on stdout,
            # the error alone, since any partial result is not a verdict.
            from specora_verify.verdict import ERROR

            args.verdict_hint = ERROR
            interrupted = format_error(
                _INTERRUPTED,
                output_format="json",
                code="INTERRUPTED",
                verdict=ERROR,
            )
            document, other_errors = _finish_json(args, "", interrupted, EXIT_ERROR, EXIT_ERROR)
            if other_errors:
                sys.stderr.write(other_errors)
            print(document)
            sys.exit(EXIT_ERROR)
        except BaseException:
            sys.stdout.write(buffer.getvalue())
            sys.stderr.write(err_buffer.getvalue())
            raise
    else:
        try:
            exit_code = _execute(args, parser)
            _signals.hold()
        except KeyboardInterrupt:
            _signals.hold()
            print(format_error(_INTERRUPTED, output_format=args.format, code="INTERRUPTED"),
                  file=sys.stderr)  # fmt: skip
            sys.exit(EXIT_ERROR)

    # Apply CI mode exit code mapping
    original_exit_code = exit_code
    exit_code = map_exit_code_for_ci(exit_code, args.ci)

    if capture:
        # The result document states the mapping itself.
        document, other_errors = _finish_json(
            args, buffer.getvalue(), err_buffer.getvalue(), original_exit_code, exit_code
        )
        if other_errors:
            sys.stderr.write(other_errors)
        print(document)
    elif args.ci and original_exit_code != exit_code:
        original_name = exit_code_name(original_exit_code)
        mapped_name = exit_code_name(exit_code)
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "ci_mode": True,
                        "original_status": original_name,
                        "mapped_status": mapped_name,
                        "exit_code": exit_code,
                    }
                ),
                file=sys.stderr,
            )
        else:
            print(
                f"\n[CI MODE] Status {original_name} mapped to {mapped_name} (exit {exit_code})",
                file=sys.stderr,
            )

    sys.exit(exit_code)


# Options that pin an expected SHA-256 value, by argparse attribute.
_EXPECTED_VALUE_OPTIONS = {
    "expected_hash": "--expected-hash",
    "expected": "--expected",
    "expected_seal": "--expected-seal",
}
_HEX64_LOWER = re.compile(r"^[0-9a-f]{64}$")


# Options that must name a file. An empty value becomes the current
# directory, which must be refused before anything tries to read it.
_FILE_OPTIONS = {
    "public_key": "--public-key",
    "signature": "--signature",
    "issuer_key_file": "--issuer-key-file",
    "private_key": "--private-key",
    "artifact": "--artifact",
    "manifest": "--manifest",
    "log": "--log",
    "public_key_file": "--public-key-file",
    "public_keys_json": "--public-keys-json",
}


def _file_option_usage_error(args: argparse.Namespace) -> int | None:
    """Refuse a file option whose value names a directory (or is empty)."""
    for attr, flag in _FILE_OPTIONS.items():
        value = getattr(args, attr, None)
        if isinstance(value, Path) and value.is_dir():
            print(
                format_error(
                    f"{flag} must name a file, got a directory ({str(value)!r}; an empty "
                    "value names the current directory). Nothing was verified.",
                    output_format=getattr(args, "format", "text"),
                    code="USAGE_ERROR",
                ),
                file=sys.stderr,
            )
            return EXIT_ERROR
    return None


def _expected_value_usage_error(args: argparse.Namespace) -> int | None:
    """Refuse an expected hash that is empty or not 64 lowercase hex characters.

    An empty value used to be treated as "not given", so a script whose hash
    variable came out empty skipped the comparison it asked for.
    """
    for attr, flag in _EXPECTED_VALUE_OPTIONS.items():
        value = getattr(args, attr, None)
        if value is None or _HEX64_LOWER.fullmatch(value):
            continue
        shown = "an empty value" if not value.strip() else f"'{value}'"
        message = (
            f"{flag} must be a SHA-256 hash (64 lowercase hex characters), got {shown}. "
            "Nothing was verified."
        )
        print(format_error(message, output_format=args.format, code="USAGE_ERROR"), file=sys.stderr)
        return EXIT_ERROR
    return None


# Commands that apply --revocation-list and --require-trusted-key.
_TRUST_OPTION_COMMANDS = frozenset({"verify", "emit-receipt"})


def _trust_option_usage_error(args: argparse.Namespace) -> int | None:
    """Refuse key-trust options that the chosen command would not apply."""
    given = []
    if getattr(args, "revocation_list", None):
        given.append("--revocation-list")
    if getattr(args, "require_trusted_key", False):
        given.append("--require-trusted-key")
    if not given:
        return None
    message = None
    if getattr(args, "command", None) not in _TRUST_OPTION_COMMANDS:
        message = (
            f"{' and '.join(given)} only apply to: {', '.join(sorted(_TRUST_OPTION_COMMANDS))}. "
            f"'{getattr(args, 'command', None)}' does not check key trust."
        )
    elif "--require-trusted-key" in given and "--revocation-list" not in given:
        message = "--require-trusted-key needs --revocation-list: there is nothing to check."
    elif args.command == "emit-receipt" and not getattr(args, "public_key", None):
        message = f"{' and '.join(given)} need --public-key: there is no key to check."
    if message is None:
        return None
    print(format_error(message, output_format=args.format, code="USAGE_ERROR"), file=sys.stderr)
    return EXIT_ERROR


def _run_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the selected command, mapping exceptions to verdicts.

    A missing optional crypto backend is NOT_VERIFIED (exit 3). Any other
    unexpected exception is an internal ERROR (exit 3). Neither is ever
    reported as a warning or as an ordinary verification failure.
    """
    from specora_verify.errors import CryptoUnavailableError
    from specora_verify.verdict import ERROR, NOT_VERIFIED

    try:
        return _dispatch(args, parser)
    except InputRejectedError as exc:
        return exc.exit_code
    except DuplicateKeyError as exc:
        from specora_verify.verdict import FAILED

        print(
            format_error(
                f"{exc}. The input is ambiguous and was not checked.",
                output_format=args.format,
                code="DUPLICATE_KEY",
                verdict=FAILED,
            ),
            file=sys.stderr,
        )
        return EXIT_FAIL
    except CryptoUnavailableError as exc:
        print(
            format_error(
                f"{exc.message} No verdict was reached for this input.",
                output_format=args.format,
                code=exc.code,
                verdict=NOT_VERIFIED,
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR
    except Exception as exc:  # top-level boundary: report, never re-raise
        if getattr(args, "verbose", False):
            import traceback

            traceback.print_exc()
        detail = str(exc) or type(exc).__name__
        if isinstance(exc, RecursionError):
            detail = "input nesting too deep"
        print(
            format_error(
                f"Internal error ({type(exc).__name__}): {detail}. "
                "No verdict was reached for this input.",
                output_format=args.format,
                code="INTERNAL_ERROR",
                verdict=ERROR,
            ),
            file=sys.stderr,
        )
        return EXIT_ERROR


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Route to the handler for the selected command."""
    exit_code = EXIT_ERROR

    if args.command == "verify":
        exit_code = cmd_verify_signature(args)
    elif args.command == "verify-log":
        exit_code = cmd_verify_log(args)
    elif args.command == "emit-receipt":
        exit_code = cmd_emit_receipt(args)
    elif args.command == "canonicalize":
        exit_code = cmd_canonicalize(args)
    elif args.command == "key-info":
        exit_code = cmd_key_info(args)
    elif args.command == "vectors":
        if args.vectors_command == "verify":
            exit_code = cmd_vectors_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "manifest":
        if args.manifest_command == "hash":
            exit_code = cmd_manifest_hash(args)
        elif args.manifest_command == "verify":
            exit_code = cmd_manifest_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "bundle":
        if args.bundle_command == "verify":
            exit_code = cmd_bundle_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "anchor":
        if args.anchor_command == "vectors":
            if hasattr(args, "anchor_vectors_command") and args.anchor_vectors_command == "verify":
                exit_code = cmd_anchor_vectors_verify(args)
            else:
                exit_code = _incomplete_command(args, parser)
        elif args.anchor_command == "hash":
            exit_code = cmd_anchor_hash(args)
        elif args.anchor_command == "verify":
            exit_code = cmd_anchor_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "receipt":
        if args.receipt_command == "vectors":
            if (
                hasattr(args, "receipt_vectors_command")
                and args.receipt_vectors_command == "verify"
            ):
                exit_code = cmd_receipt_vectors_verify(args)
            else:
                exit_code = _incomplete_command(args, parser)
        elif args.receipt_command == "hash":
            exit_code = cmd_receipt_hash(args)
        elif args.receipt_command == "verify":
            exit_code = cmd_receipt_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "certify":
        if args.certify_command == "scaffold":
            exit_code = cmd_certify_scaffold(args)
        elif args.certify_command == "check":
            exit_code = cmd_certify_check(args)
        elif args.certify_command == "attest":
            exit_code = cmd_certify_attest(args)
        elif args.certify_command == "vectors":
            if (
                hasattr(args, "certify_vectors_command")
                and args.certify_vectors_command == "verify"
            ):
                exit_code = cmd_certify_vectors_verify(args)
            else:
                exit_code = _incomplete_command(args, parser)
        elif args.certify_command == "hash":
            exit_code = cmd_certify_hash(args)
        elif args.certify_command == "verify":
            exit_code = cmd_certify_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "read":
        if args.read_command == "anthropic":
            exit_code = cmd_read_anthropic(args)
        elif args.read_command == "cloudtrail":
            exit_code = cmd_read_cloudtrail(args)
        elif args.read_command == "azure-cl":
            exit_code = cmd_read_azure_cl(args)
        elif args.read_command == "openai":
            exit_code = cmd_read_openai(args)
        elif args.read_command == "langsmith":
            exit_code = cmd_read_langsmith(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "run":
        exit_code = cmd_run(args)
    elif args.command == "verify-external-anchor":
        exit_code = cmd_verify_external_anchor(args)
    elif args.command == "verify-external-anchor-chain":
        exit_code = cmd_verify_external_anchor_chain(args)
    elif args.command == "mirror":
        if args.mirror_command == "verify-latest":
            exit_code = cmd_mirror_verify_latest(args)
        elif args.mirror_command == "verify-anchors":
            exit_code = cmd_mirror_verify_anchors(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "witness":
        if args.witness_command == "verify":
            exit_code = cmd_witness_verify(args)
        elif args.witness_command == "verify-network":
            exit_code = cmd_witness_verify_network(args)
        elif args.witness_command == "registry-info":
            exit_code = cmd_witness_registry_info(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "registry":
        if args.registry_command == "verify":
            exit_code = cmd_registry_verify(args)
        elif args.registry_command == "verify-chain":
            exit_code = cmd_registry_verify_chain(args)
        elif args.registry_command == "info":
            exit_code = cmd_registry_info(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "stp":
        if args.stp_command == "init":
            exit_code = cmd_stp_init(args)
        elif args.stp_command == "verify":
            exit_code = cmd_stp_verify(args)
        elif args.stp_command == "simulate":
            exit_code = cmd_stp_simulate(args)
        elif args.stp_command == "inspect":
            exit_code = cmd_stp_inspect(args)
        elif args.stp_command == "vectors":
            if hasattr(args, "stp_vectors_command") and args.stp_vectors_command == "verify":
                exit_code = cmd_stp_vectors_verify(args)
            else:
                exit_code = _incomplete_command(args, parser)
        elif args.stp_command == "hash":
            exit_code = cmd_stp_hash(args)
        elif args.stp_command == "certify":
            if args.stp_certify_command == "scaffold":
                exit_code = cmd_stp_certify_scaffold(args)
            elif args.stp_certify_command == "check":
                exit_code = cmd_stp_certify_check(args)
            elif args.stp_certify_command == "attest":
                exit_code = cmd_stp_certify_attest(args)
            elif args.stp_certify_command == "verify":
                exit_code = cmd_stp_certify_verify(args)
            elif args.stp_certify_command == "vectors":
                if (
                    hasattr(args, "stp_certify_vectors_command")
                    and args.stp_certify_vectors_command == "verify"
                ):
                    exit_code = cmd_stp_certify_vectors_verify(args)
                else:
                    exit_code = _incomplete_command(args, parser)
            else:
                exit_code = _incomplete_command(args, parser)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "agent-identity":
        if args.agent_identity_command == "verify":
            exit_code = cmd_agent_identity_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "regulatory-export":
        if args.regulatory_export_command == "verify":
            exit_code = cmd_regulatory_export_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    elif args.command == "package":
        if args.package_command == "verify":
            exit_code = cmd_package_verify(args)
        else:
            exit_code = _incomplete_command(args, parser)
    else:
        exit_code = _incomplete_command(args, parser)

    return exit_code


if __name__ == "__main__":
    main()
