"""Exit codes and error definitions for specora-verify.

Exit code contract (RCP-96):
- 0: PASS - Verification succeeded over at least one item
- 1: WARN - Checks that ran passed, but a check did not run or key trust is
  unknown (e.g., no key supplied, retired key, unknown key trust)
- 2: FAIL - Verification failed (hash mismatch, invalid structure, revoked key)
  or there was nothing to verify (zero items)
- 3: ERROR - No verdict reached: operational error (file not found, bad
  arguments), a required optional dependency is missing, or an internal error

See ``specora_verify.verdict`` for the verdict names behind these codes.

CI Mode:
- With --ci flag, WARN (1) is mapped to FAIL (2) for pipeline compatibility.
- This ensures any non-zero "warning" exits as failure in automated contexts.
"""

from __future__ import annotations

# Exit codes matching CI convention
EXIT_PASS = 0
EXIT_WARN = 1  # Warning-level issues (retired key, unknown trust)
EXIT_FAIL = 2
EXIT_ERROR = 3


def map_exit_code_for_ci(exit_code: int, ci_mode: bool) -> int:
    """Map exit code for CI mode.

    In CI mode, WARN (1) is mapped to FAIL (2) so pipelines treat
    any non-zero as failure.

    Args:
        exit_code: Original exit code
        ci_mode: Whether CI mode is enabled

    Returns:
        Mapped exit code
    """
    if ci_mode and exit_code == EXIT_WARN:
        return EXIT_FAIL
    return exit_code


def exit_code_name(exit_code: int) -> str:
    """Get human-readable name for exit code."""
    return {
        EXIT_PASS: "PASS",
        EXIT_WARN: "WARN",
        EXIT_FAIL: "FAIL",
        EXIT_ERROR: "ERROR",
    }.get(exit_code, "UNKNOWN")


class VerificationError(Exception):
    """Base exception for verification errors."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CryptoUnavailableError(VerificationError):
    """A signature or key check was required but ``cryptography`` is not installed.

    Raised instead of skipping the check, so that a missing optional dependency
    can never turn into a passing result. The CLI reports it as NOT_VERIFIED
    with exit code 3.
    """

    def __init__(self, what: str = "Signature verification") -> None:
        super().__init__(
            "CRYPTO_MISSING",
            f"{what} requires the 'cryptography' package, which is not installed. "
            "Install with: pip install specora-verify[crypto]",
        )


class FileNotFoundError(VerificationError):
    """Input file does not exist."""

    def __init__(self, path: str) -> None:
        super().__init__("FILE_NOT_FOUND", f"File not found: {path}")
        self.path = path


class ParseError(VerificationError):
    """JSON parse failure."""

    def __init__(self, path: str, detail: str) -> None:
        super().__init__("PARSE_ERROR", f"Failed to parse {path}: {detail}")
        self.path = path
        self.detail = detail


class MissingFieldError(VerificationError):
    """Required field missing from manifest."""

    def __init__(self, field: str, spec_id: str) -> None:
        super().__init__(
            "MISSING_FIELD",
            f"Required field '{field}' missing for {spec_id}",
        )
        self.field = field
        self.spec_id = spec_id


class TypeValidationError(VerificationError):
    """Field type constraint violation."""

    def __init__(self, field: str, expected: str, actual: str) -> None:
        super().__init__(
            "TYPE_ERROR",
            f"Field '{field}' expected {expected}, got {actual}",
        )
        self.field = field
        self.expected = expected
        self.actual = actual


class HashMismatchError(VerificationError):
    """Computed hash differs from expected."""

    def __init__(self, computed: str, expected: str) -> None:
        super().__init__(
            "HASH_MISMATCH",
            f"Hash mismatch: computed {computed}, expected {expected}",
        )
        self.computed = computed
        self.expected = expected


class UnknownContractError(VerificationError):
    """Unrecognized spec_id or schema version."""

    def __init__(self, spec_id: str, version: str) -> None:
        super().__init__(
            "UNKNOWN_CONTRACT",
            f"Unknown manifest contract: {spec_id} v{version}",
        )
        self.spec_id = spec_id
        self.version = version


class ZipMalformedError(VerificationError):
    """Invalid ZIP structure."""

    def __init__(self, detail: str) -> None:
        super().__init__("ZIP_MALFORMED", f"Malformed ZIP bundle: {detail}")
        self.detail = detail


class ReaderError(VerificationError):
    """Base exception for provider audit-log reader failures.

    Readers produce Specora evidence bundles from upstream provider audit
    exports (Anthropic Compliance API, AWS CloudTrail Lake, etc.). Any
    hard failure during parse, validation, schema mapping, or cryptographic
    verification raises a ReaderError subclass. Non-strict reads collect
    per-record failures into ReadResult.warnings instead of raising.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code, message)


class ReaderSchemaError(ReaderError):
    """Upstream export does not conform to the expected schema."""

    def __init__(self, provider: str, detail: str, line: int | None = None) -> None:
        location = f" at line {line}" if line is not None else ""
        super().__init__(
            "READER_SCHEMA_ERROR",
            f"{provider} reader schema error{location}: {detail}",
        )
        self.provider = provider
        self.detail = detail
        self.line = line


class ReaderCryptoError(ReaderError):
    """Upstream signature verification or cryptographic check failed."""

    def __init__(self, provider: str, detail: str) -> None:
        super().__init__(
            "READER_CRYPTO_ERROR",
            f"{provider} reader crypto error: {detail}",
        )
        self.provider = provider
        self.detail = detail


class ReaderIOError(ReaderError):
    """Reader could not read its input file."""

    def __init__(self, path: str, detail: str) -> None:
        super().__init__(
            "READER_IO_ERROR",
            f"Reader I/O error for {path}: {detail}",
        )
        self.path = path
        self.detail = detail
