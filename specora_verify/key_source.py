"""Where a verification key came from, and an optional fingerprint pin.

specora-verify ships no pinned trust anchor. Every key it verifies with is
supplied by the caller (a file, a hex string, a URL the caller names, or a
registry file the caller passes). A signature check proves the input was
signed by the holder of that key, nothing about who the holder is. Results
that relied on such a key carry a ``key_source`` record saying so, and the
caller can pin the key they expect with ``--expect-fingerprint``.

Fingerprints follow wire spec v1.0 section 4.4: the SHA-256 of the raw 32-byte
Ed25519 public key, as 64 lowercase hex characters. Parsing here is stdlib
only, so the record and the pin work without the optional ``cryptography``
package.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

from specora_verify.fingerprint import compute_key_fingerprint, derive_key_id
from specora_verify.jsonload import loads_strict

KEY_SOURCE_CALLER = "caller_supplied"

# DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410); the raw key follows.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def raw_ed25519_public_key(data: str | bytes) -> bytes | None:
    """Return the raw 32-byte Ed25519 key from PEM, base64, hex or raw input.

    Returns None when the input is none of these.
    """
    blob = data.encode("utf-8") if isinstance(data, str) else data
    if len(blob) == 32 and not blob.strip().startswith(b"-----BEGIN"):
        # Could be raw bytes, or (unlikely) 32 printable characters. Raw wins
        # only when it does not look like text.
        try:
            blob.decode("ascii")
        except UnicodeDecodeError:
            return blob
    text = blob.decode("utf-8", errors="replace").strip()
    if text.startswith("-----BEGIN PUBLIC KEY-----"):
        body = "".join(
            line.strip() for line in text.splitlines() if line and not line.startswith("-----")
        )
        try:
            der = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(der) == 44 and der.startswith(_ED25519_SPKI_PREFIX):
            return der[len(_ED25519_SPKI_PREFIX) :]
        return None
    if _HEX64.match(text):
        return bytes.fromhex(text)
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return decoded if len(decoded) == 32 else None


def normalize_fingerprint(value: str) -> str:
    """Normalize a fingerprint given on the command line.

    Accepts 64 hex characters, optionally prefixed ``sha256:`` and optionally
    separated by colons. Returns 64 lowercase hex characters.

    Raises:
        ValueError: the value is not a SHA-256 fingerprint
    """
    text = value.strip()
    if text.lower().startswith("sha256:"):
        text = text[len("sha256:") :]
    text = text.replace(":", "")
    if not _HEX64.match(text):
        raise ValueError(
            f"--expect-fingerprint must be a SHA-256 key fingerprint (64 hex characters), "
            f"got '{value}'"
        )
    return text.lower()


@dataclass
class KeySource:
    """A verification key supplied by the caller."""

    supplied_via: str
    fingerprint: str | None = None
    expected_fingerprint: str | None = None
    detail: str | None = None
    # For keys that come inside a file of several keys (a witness registry):
    # the SHA-256 of that file, shown instead of a single key fingerprint.
    key_file_sha256: str | None = None
    # The SHA-256 the caller expects for that file (--expect-registry-sha256).
    expected_key_file_sha256: str | None = None
    # True for commands whose result is VERIFIED only with a pinned key; an
    # unpinned key then limits the verdict (``key_not_pinned``).
    pin_required: bool = False
    # The option that pins this key, named in the text output.
    pin_option: str = "--expect-fingerprint"

    @classmethod
    def from_key_data(
        cls,
        data: str | bytes | None,
        *,
        supplied_via: str,
        expected_fingerprint: str | None = None,
        detail: str | None = None,
    ) -> KeySource:
        raw = raw_ed25519_public_key(data) if data is not None else None
        return cls(
            supplied_via=supplied_via,
            fingerprint=compute_key_fingerprint(raw) if raw is not None else None,
            expected_fingerprint=expected_fingerprint,
            detail=detail,
        )

    @property
    def derived_key_id(self) -> str | None:
        return derive_key_id(self.fingerprint) if self.fingerprint else None

    @property
    def expected_fingerprint_match(self) -> bool | None:
        if self.expected_fingerprint is None:
            return None
        return self.fingerprint == self.expected_fingerprint

    @property
    def pinned(self) -> bool:
        """True when the caller pinned this key (or its key file) and it matches."""
        if self.key_file_sha256 is not None:
            return (
                self.expected_key_file_sha256 is not None
                and self.expected_key_file_sha256 == self.key_file_sha256
            )
        return self.expected_fingerprint_match is True

    @property
    def limits_verdict(self) -> bool:
        """True when this key turns VERIFIED into VERIFIED_LIMITED."""
        return self.pin_required and not self.pinned

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "key_source": KEY_SOURCE_CALLER,
            "supplied_via": self.supplied_via,
            "key_fingerprint_sha256": self.fingerprint,
            "derived_key_id": self.derived_key_id,
            "pinned_trust_anchor_checked": self.pinned,
            "expected_fingerprint": self.expected_fingerprint,
            "expected_fingerprint_match": self.expected_fingerprint_match,
        }
        if self.key_file_sha256:
            data["key_file_sha256"] = self.key_file_sha256
            data["expected_key_file_sha256"] = self.expected_key_file_sha256
        if self.detail:
            data["detail"] = self.detail
        return data

    def text_lines(self) -> list[str]:
        if self.fingerprint is None and self.key_file_sha256:
            what = f"keys from a file with sha256 {self.key_file_sha256}"
        else:
            what = f"fingerprint {self.fingerprint or 'unreadable'}"
        lines = ["", f"Key Source:     supplied by the caller ({self.supplied_via}), {what}"]
        if self.pinned:
            pinned_by = "SHA-256" if self.key_file_sha256 is not None else "fingerprint"
            lines.append(
                f"                Pinned: the key matches the {pinned_by} given with "
                f"{self.pin_option}."
            )
        else:
            lines.append(
                "                NOT checked against a pinned trust anchor: this result "
                "proves only that the holder of this key signed the input."
            )
            if self.pin_required:
                what = "SHA-256" if self.key_file_sha256 is not None else "fingerprint"
                lines.append(
                    f"                Pass {self.pin_option} with the {what} you "
                    "expect for VERIFIED (exit 0)."
                )
        if self.detail:
            lines.append(f"                {self.detail}")
        return lines


def attach_key_source(output: str, key_source: KeySource | None, output_format: str) -> str:
    """Add the key-source record to a command's formatted output.

    JSON output gains a top-level ``key_source`` object. Text output gains the
    key-source lines before the closing divider (or at the end).
    """
    if key_source is None:
        return output
    if output_format == "json":
        import json

        try:
            data = loads_strict(output)
        except ValueError:
            return output
        if not isinstance(data, dict):
            return output
        data["key_source"] = key_source.to_dict()
        passed = data.get("verdict") == "VERIFIED" or (
            "verdict" not in data and data.get("valid") is True
        )
        if key_source.limits_verdict and passed:
            from specora_verify.verdict import LIMIT_KEY_NOT_PINNED, VERIFIED_LIMITED

            data["verdict"] = VERIFIED_LIMITED
            limitations = data.get("limitations")
            data["limitations"] = [
                *(limitations if isinstance(limitations, list) else []),
                LIMIT_KEY_NOT_PINNED,
            ]
        elif passed and "verdict" not in data:
            # A pass with the key checked: state the verdict, as other commands do.
            from specora_verify.verdict import VERIFIED

            data["verdict"] = VERIFIED
            data["limitations"] = []
        indent = 2 if "\n" in output.strip() else None
        return json.dumps(data, indent=indent)
    lines = output.split("\n")
    extra = key_source.text_lines()
    if lines and lines[-1].startswith("====="):
        return "\n".join(lines[:-1] + extra + lines[-1:])
    return "\n".join(lines + extra)
