"""Check a downloaded specora-verify release file.

    python -m specora_verify.release [version] --artifact FILE

Every file of a release is signed in the release workflow with Sigstore, and
its bundle is published beside it as ``<file name>.sigstore.json``. The check
verifies the file against that bundle.

Security model:
- The signing certificate must come from GitHub Actions and name this
  repository, its release workflow and the tag of the stated version.
- The bundle is read from beside the file, or fetched from the GitHub release.
  Where it comes from does not matter for trust: the pinned identity decides.
- Without a file there is nothing to check, so there is no result.

Exit codes:
- 0: verified
- 1: not verified
- 2: could not check (network, or no sigstore package 4.0 or newer)
- 3: invalid arguments
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from specora_verify import __version__

# =============================================================================
# Identity Pinning Constants (Critical for Security)
# =============================================================================

# GitHub repository (MUST match exactly). These must match the public repo
# the release pipeline runs in — see tests/test_release.py, which asserts they
# agree with pyproject's [project.urls] Repository so they can't drift again.
GITHUB_OWNER = "SpecoraAI"
GITHUB_REPO = "specora-verify"

# GitHub release base URL
GITHUB_RELEASES_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download"

# Sigstore verification settings - strict identity pinning
SIGSTORE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# Expected workflow file path (MUST match exactly). The release job that signs
# artifacts lives in ci.yml (job `release:`, gated on `v*` tags); the tag-ref
# pinning below (@refs/tags/v{version}) is what makes the identity specific to
# a release run, not to every ci.yml invocation.
SIGSTORE_WORKFLOW_PATH = ".github/workflows/ci.yml"

# Certificate identity pattern - pinned to specific workflow and tag
SIGSTORE_CERT_IDENTITY_PATTERN = (
    f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/{SIGSTORE_WORKFLOW_PATH}"
    "@refs/tags/v{version}"
)

# Expected repository in certificate
SIGSTORE_EXPECTED_REPOSITORY = f"{GITHUB_OWNER}/{GITHUB_REPO}"


# =============================================================================
# Exit Codes
# =============================================================================

EXIT_SUCCESS = 0
EXIT_NOT_VERIFIED = 1
EXIT_COULD_NOT_CHECK = 2
EXIT_INVALID_ARGS = 3

BUNDLE_SUFFIX = ".sigstore.json"

# A published bundle is about 11 KB.
MAX_BUNDLE_BYTES = 1024 * 1024

_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-]*", re.ASCII)


class CouldNotCheckError(Exception):
    """The check could not run, so nothing is known about the file."""


@dataclass
class ReleaseVerificationResult:
    """Result of checking one release file."""

    version: str
    artifact: str
    sha256: str
    verified: bool
    bundle_source: str | None
    sigstore_log_index: int | None
    error: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "artifact": self.artifact,
            "sha256": self.sha256,
            "verified": self.verified,
            "bundle_source": self.bundle_source,
            "sigstore_log_index": self.sigstore_log_index,
            "error": self.error,
        }


def bundle_url(version: str, file_name: str) -> str:
    """Where the release publishes the bundle of ``file_name``."""
    name = urllib.parse.quote(file_name + BUNDLE_SUFFIX, safe="")
    return f"{GITHUB_RELEASES_URL}/v{version}/{name}"


def _fetch_bundle(url: str) -> str | None:
    """Fetch a published bundle. ``None`` means the release has no such file."""
    try:
        # url starts with the GITHUB_RELEASES_URL https constant; the version
        # is matched against _VERSION and the file name is percent-encoded.
        with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 # nosec B310
            data: bytes = response.read(MAX_BUNDLE_BYTES + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise CouldNotCheckError(f"GitHub answered HTTP {e.code} for {url}") from e
    except (OSError, http.client.HTTPException) as e:  # URLError is an OSError
        raise CouldNotCheckError(f"Could not fetch {url}: {e}") from e
    if len(data) > MAX_BUNDLE_BYTES:
        raise CouldNotCheckError(f"The answer for {url} is too large to be a bundle")
    return data.decode("utf-8", errors="replace")


def verify_sigstore_signature(
    content: bytes,
    bundle_text: str,
    version: str,
    offline: bool = False,
) -> tuple[bool, int | None, str | None]:
    """Verify ``content`` against a Sigstore bundle with the pinned identity.

    Args:
        content: The bytes of the release file
        bundle_text: The bundle as JSON text
        version: Release version the file must belong to
        offline: Use the Sigstore trust root that is stored locally

    Returns:
        Tuple of (verified, log_index, error_message)

    Raises:
        CouldNotCheckError: sigstore 4 is not installed, or its trust root could not
            be loaded
    """
    # Older releases cannot read the timestamps in the published bundles and
    # would refuse a good file.
    needed = 'The sigstore package 4.0 or newer is needed: pip install "specora-verify[sigstore]"'
    try:
        from sigstore import __version__ as sigstore_version
        from sigstore.models import Bundle
        from sigstore.verify import Verifier
        from sigstore.verify.policy import AllOf, GitHubWorkflowRepository, Identity
    except ImportError as e:
        raise CouldNotCheckError(needed) from e
    if int(sigstore_version.split(".")[0]) < 4:
        raise CouldNotCheckError(f"{needed} (found {sigstore_version})")

    try:
        verifier = Verifier.production(offline=offline)
    except Exception as e:
        raise CouldNotCheckError(f"Could not load the Sigstore trust root: {e}") from e

    try:
        bundle = Bundle.from_json(bundle_text)

        # The certificate must be issued to GitHub Actions (issuer), for our
        # release workflow at the tag of this version (identity), in our
        # repository. verify_artifact raises on any failure: signature,
        # certificate chain, transparency log or policy.
        policy = AllOf(
            [
                Identity(
                    identity=SIGSTORE_CERT_IDENTITY_PATTERN.format(version=version),
                    issuer=SIGSTORE_OIDC_ISSUER,
                ),
                GitHubWorkflowRepository(SIGSTORE_EXPECTED_REPOSITORY),
            ]
        )
        verifier.verify_artifact(input_=content, bundle=bundle, policy=policy)
        entries = bundle._inner.verification_material.tlog_entries
        return True, int(entries[0].log_index) if entries else None, None
    except Exception as e:
        return False, None, str(e) or type(e).__name__


def verify_release(
    version: str,
    artifact_path: Path,
    offline: bool = False,
) -> ReleaseVerificationResult:
    """Check one downloaded release file.

    Args:
        version: Version the file must belong to (e.g., "1.0.0")
        artifact_path: The downloaded file, under its published name
        offline: Make no network request; the bundle must be beside the file

    Returns:
        ReleaseVerificationResult

    Raises:
        ValueError: ``version`` is not a version number
        CouldNotCheckError: The check could not run
    """
    if not _VERSION.fullmatch(version):
        raise ValueError(f"Invalid version format: {version}")

    beside = artifact_path.with_name(artifact_path.name + BUNDLE_SUFFIX)
    try:
        content = artifact_path.read_bytes()
        bundle_text = (
            beside.read_text(encoding="utf-8", errors="replace") if beside.exists() else None
        )
    except OSError as e:
        raise CouldNotCheckError(f"Could not read the file or its bundle: {e}") from e

    result = ReleaseVerificationResult(
        version=version,
        artifact=artifact_path.name,
        sha256=hashlib.sha256(content).hexdigest(),
        verified=False,
        bundle_source=None,
        sigstore_log_index=None,
        error=None,
    )

    if bundle_text is not None:
        result.bundle_source = str(beside)
    elif offline:
        raise CouldNotCheckError(f"Offline, and the bundle is not beside the file: {beside}")
    else:
        url = bundle_url(version, artifact_path.name)
        bundle_text = _fetch_bundle(url)
        if bundle_text is None:
            result.error = (
                f"Release {version} publishes no bundle for a file named "
                f"{artifact_path.name}. Keep the published file name."
            )
            return result
        result.bundle_source = url

    result.verified, result.sigstore_log_index, result.error = verify_sigstore_signature(
        content, bundle_text, version, offline=offline
    )
    return result


def format_verification_result(result: ReleaseVerificationResult) -> str:
    """Format a result for the terminal."""
    lines = [
        f"File:      {result.artifact}",
        f"SHA-256:   {result.sha256}",
        f"Release:   {result.version}",
        f"Bundle:    {result.bundle_source or 'none'}",
    ]
    if result.sigstore_log_index is not None:
        lines.append(
            f"Log entry: https://search.sigstore.dev/?logIndex={result.sigstore_log_index}"
        )
    if result.error:
        lines.append(f"Error:     {result.error}")
    lines.append(f"Verified:  {'YES' if result.verified else 'NO'}")
    return "\n".join(lines)


def _print(text: str, *, error: bool = False) -> None:
    # File names and library messages can hold any character; the terminal's
    # encoding may not.
    safe = text.encode("ascii", errors="backslashreplace").decode("ascii")
    print(safe, file=sys.stderr if error else sys.stdout)


def main(args: list[str] | None = None) -> int:
    """Entry point of ``python -m specora_verify.release``."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m specora_verify.release",
        description="Check a downloaded specora-verify release file against its Sigstore bundle",
        epilog=(
            "Exit codes:\n"
            "  0  Verified\n"
            "  1  Not verified\n"
            "  2  Could not check (network, or no sigstore package 4.0 or newer)\n"
            "  3  Invalid arguments\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "version",
        nargs="?",
        default=__version__,
        help="Version the file must belong to (default: the installed version)",
    )
    parser.add_argument(
        "--artifact",
        type=Path,
        required=True,
        help="Downloaded release file, under its published name",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Make no network request; needs <file name>.sigstore.json beside the file",
    )

    try:
        parsed = parser.parse_args(args)
    except SystemExit as e:
        return EXIT_SUCCESS if e.code == 0 else EXIT_INVALID_ARGS

    if not parsed.artifact.is_file():
        _print(f"Error: No such file: {parsed.artifact}", error=True)
        return EXIT_INVALID_ARGS

    try:
        result = verify_release(parsed.version, parsed.artifact, offline=parsed.offline)
    except ValueError as e:
        _print(f"Error: {e}", error=True)
        return EXIT_INVALID_ARGS
    except CouldNotCheckError as e:
        _print(f"Could not check: {e}", error=True)
        return EXIT_COULD_NOT_CHECK

    if parsed.format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    else:
        _print(format_verification_result(result))
    return EXIT_SUCCESS if result.verified else EXIT_NOT_VERIFIED


if __name__ == "__main__":
    sys.exit(main())
