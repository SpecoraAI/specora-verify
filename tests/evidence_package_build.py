"""Helpers for the evidence package tests: the vectors, and a way to change them.

``Rebuilder`` signs a changed package again with a key made fresh for each
test run, so a test can reach the checks behind the signature (counts,
records, numbering) instead of stopping at step 4. That key is never written
to disk.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from specora_verify.evidence_package.archive import (
    DEFAULT_MAX_UNCOMPRESSED_BYTES,
    read_entries,
)
from specora_verify.evidence_package.canonical import canonical_bytes
from specora_verify.evidence_package.errors import PackageCheckError
from specora_verify.evidence_package.verify import VerifiedPackage, verify_entries
from specora_verify.signature import load_public_key

VECTORS = Path(__file__).resolve().parents[1] / "specora_verify" / "vectors" / "evidence-package"
EXPECTED: dict[str, Any] = json.loads((VECTORS / "expected.json").read_text(encoding="utf-8"))
TEST_KEY_PATH = VECTORS / "keys" / "test-signing-key.pub.pem"
WRONG_KEY_PATH = VECTORS / "keys" / "wrong-key.pub.pem"
TEST_KEY_ID: str = EXPECTED["key_id"]
WRONG_KEY_ID: str = EXPECTED["wrong_key_id"]
TEST_FINGERPRINT: str = EXPECTED["key_fingerprint_sha256"]
GAPS = VECTORS / "valid" / "two-gaps.zip"
ZERO = VECTORS / "valid" / "zero.zip"

MANIFEST = "manifest.json"
PROXY = "records/proxy_attempts.jsonl"
SELF = "records/self_reported.jsonl"
LIMITATIONS = "limitations.json"
SIGNATURE = "signature.json"
ALL_FILES = (MANIFEST, PROXY, SELF, LIMITATIONS, SIGNATURE)


def public_key(path: Path) -> Ed25519PublicKey:
    return load_public_key(path.read_bytes(), "pem")


def read_zip(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        return {info.filename: zf.read(info) for info in zf.infolist()}


def make_zip(
    entries: list[tuple[str, bytes]] | dict[str, bytes],
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    items = list(entries.items()) if isinstance(entries, dict) else list(entries)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in items:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            # On Windows ZipInfo turns a backslash into a slash; keep the name as given.
            info.filename = name
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = compression
            zf.writestr(info, data)
    return buf.getvalue()


def lines_of(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.split(b"\n")[:-1]]


def jsonl(records: list[dict[str, Any]]) -> bytes:
    return b"".join(canonical_bytes(r) + b"\n" for r in records)


def _record_id(line: bytes) -> Any:
    try:
        return json.loads(line).get("record_id")
    except ValueError:
        return None


class Rebuilder:
    """Rebuild a package from parts and sign it with a fresh test key."""

    def __init__(self) -> None:
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key()
        self.raw = self.public.public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = "rebuild-test-key"

    def build(
        self,
        files: dict[str, bytes],
        *,
        proxy: list[dict[str, Any]] | None = None,
        self_reported: list[dict[str, Any]] | None = None,
        proxy_bytes: bytes | None = None,
        limitations_bytes: bytes | None = None,
        manifest_edit: Callable[[dict[str, Any]], Any] | None = None,
        manifest_bytes_edit: Callable[[bytes], bytes] | None = None,
        signature_edit: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, bytes]:
        """New files: records listed again, hashes updated, signed.

        Edits run after the honest values are filled in, so a test can make
        exactly one thing wrong.
        """
        out = dict(files)
        if proxy is not None:
            out[PROXY] = jsonl(proxy)
        if self_reported is not None:
            out[SELF] = jsonl(self_reported)
        if proxy_bytes is not None:
            out[PROXY] = proxy_bytes
        if limitations_bytes is not None:
            out[LIMITATIONS] = limitations_bytes
        manifest = json.loads(files[MANIFEST])
        manifest["signing"]["key_id"] = self.key_id
        for name in (LIMITATIONS, PROXY, SELF):
            manifest["files"][name] = {
                "bytes": len(out[name]),
                "sha256": hashlib.sha256(out[name]).hexdigest(),
            }
        for key, name in (("proxy_attempts", PROXY), ("self_reported", SELF)):
            lines = out[name].split(b"\n")[:-1] if out[name] else []
            manifest["records"][key] = [
                {
                    "position": i,
                    "record_id": _record_id(line),
                    "sha256": hashlib.sha256(line).hexdigest(),
                }
                for i, line in enumerate(lines, start=1)
            ]
        if manifest_edit is not None:
            manifest_edit(manifest)
        manifest_bytes = canonical_bytes(manifest)
        if manifest_bytes_edit is not None:
            manifest_bytes = manifest_bytes_edit(manifest_bytes)
        out[MANIFEST] = manifest_bytes
        sig = json.loads(files[SIGNATURE])
        sig.pop("signature")
        sig["key_id"] = self.key_id
        sig["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        if signature_edit is not None:
            signature_edit(sig)
        body = {k: v for k, v in sig.items() if k != "signature"}
        signature = base64.b64encode(self.private.sign(canonical_bytes(body))).decode()
        sig.setdefault("signature", signature)
        out[SIGNATURE] = canonical_bytes(sig)
        return out


def check(
    package: dict[str, bytes] | bytes,
    key: Ed25519PublicKey,
    key_id: str,
    limit: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
) -> VerifiedPackage | PackageCheckError:
    """Run every step on an in-memory package; return the result or the failure."""
    data = make_zip(package) if isinstance(package, dict) else package
    try:
        return verify_entries(read_entries(data, limit), key, key_id)
    except PackageCheckError as failure:
        return failure


def assert_fails(result: VerifiedPackage | PackageCheckError, step: int, code: str) -> None:
    assert isinstance(result, PackageCheckError), "the package was accepted"
    assert (result.step, result.code) == (step, code), str(result)
