"""Verdicts reported by specora-verify and the exit code for each.

Every verification command ends in exactly one verdict:

- ``VERIFIED`` (exit 0): every check the command performs ran and passed,
  over at least one item.
- ``VERIFIED_LIMITED`` (exit 1): the checks that ran passed, but at least one
  check did not run. The result names each check that did not run (for
  example ``not_authenticated`` or ``signatures_not_checked``). A command may
  offer an explicit flag that accepts a named limitation, in which case the
  verdict text still names it and the exit code is 0.
- ``FAILED`` (exit 2): a check ran and the input did not pass it.
- ``NO_EVIDENCE`` (exit 2): there was nothing to check (for example a bundle
  that lists zero artifacts or a log with zero entries). Zero items checked
  is never a pass.
- ``NOT_VERIFIED`` (exit 3): a required check could not run, for example
  because the optional ``cryptography`` package is not installed. No verdict
  about the input was reached.
- ``ERROR`` (exit 3): an operational error (unreadable file, bad arguments) or
  an internal error in the tool. No verdict about the input was reached.

With ``--ci``, exit 1 is mapped to exit 2.
"""

from __future__ import annotations

from specora_verify.errors import EXIT_ERROR, EXIT_FAIL, EXIT_PASS, EXIT_WARN

VERIFIED = "VERIFIED"
VERIFIED_LIMITED = "VERIFIED_LIMITED"
FAILED = "FAILED"
NO_EVIDENCE = "NO_EVIDENCE"
NOT_VERIFIED = "NOT_VERIFIED"
ERROR = "ERROR"

ALL_VERDICTS = (VERIFIED, VERIFIED_LIMITED, FAILED, NO_EVIDENCE, NOT_VERIFIED, ERROR)

# Named limitations carried by a VERIFIED_LIMITED verdict.
LIMIT_NOT_AUTHENTICATED = "not_authenticated"
LIMIT_SIGNATURES_NOT_CHECKED = "signatures_not_checked"
LIMIT_REQUIREMENTS_NOT_VERIFIED = "requirements_not_verified"
LIMIT_EVIDENCE_NOT_CHECKED = "evidence_not_checked"
LIMIT_KEY_TRUST_UNKNOWN = "key_trust_unknown"
LIMIT_KEY_RETIRED = "key_retired"
LIMIT_KEY_NOT_PINNED = "key_not_pinned"
LIMIT_WITNESSES_NOT_ALL_VALID = "witnesses_not_all_valid"

ALL_LIMITATIONS = (
    LIMIT_NOT_AUTHENTICATED,
    LIMIT_SIGNATURES_NOT_CHECKED,
    LIMIT_REQUIREMENTS_NOT_VERIFIED,
    LIMIT_EVIDENCE_NOT_CHECKED,
    LIMIT_KEY_TRUST_UNKNOWN,
    LIMIT_KEY_RETIRED,
    LIMIT_KEY_NOT_PINNED,
    LIMIT_WITNESSES_NOT_ALL_VALID,
)

_LIMIT_TEXT = {
    LIMIT_NOT_AUTHENTICATED: "NOT authenticated: no signature over this input was verified",
    LIMIT_SIGNATURES_NOT_CHECKED: "signatures were NOT checked",
    LIMIT_REQUIREMENTS_NOT_VERIFIED: (
        "requirements NOT verified: artifacts are present and passed structural "
        "checks, but no requirement was tested"
    ),
    LIMIT_EVIDENCE_NOT_CHECKED: (
        "evidence NOT checked: the listed evidence hashes were not compared with any bundle"
    ),
    LIMIT_KEY_TRUST_UNKNOWN: (
        "key trust unknown: no revocation list names the signing key as active"
    ),
    LIMIT_KEY_RETIRED: "the signing key is retired in the revocation list",
    LIMIT_KEY_NOT_PINNED: (
        "key NOT pinned: the signature is valid, but the key was supplied by the "
        "caller and not matched with --expect-fingerprint (for witness keys, the "
        "registry file with --expect-registry-sha256), so it is not trusted"
    ),
    LIMIT_WITNESSES_NOT_ALL_VALID: (
        "the quorum was met, but at least one witness statement did not pass"
    ),
}

_EXIT = {
    VERIFIED: EXIT_PASS,
    VERIFIED_LIMITED: EXIT_WARN,
    FAILED: EXIT_FAIL,
    NO_EVIDENCE: EXIT_FAIL,
    NOT_VERIFIED: EXIT_ERROR,
    ERROR: EXIT_ERROR,
}


def exit_code_for(verdict: str, *, limitation_accepted: bool = False) -> int:
    """Return the exit code for a verdict.

    ``limitation_accepted`` is true only when the caller passed an explicit
    flag accepting the limitation a VERIFIED_LIMITED verdict carries. It has
    no effect on any other verdict.
    """
    if verdict == VERIFIED_LIMITED and limitation_accepted:
        return EXIT_PASS
    return _EXIT[verdict]


def describe(verdict: str, limitations: list[str] | tuple[str, ...] = ()) -> str:
    """One-line human description of a verdict."""
    if verdict == VERIFIED_LIMITED and limitations:
        detail = "; ".join(_LIMIT_TEXT.get(code, code) for code in limitations)
        return f"{verdict} ({detail})"
    return verdict
