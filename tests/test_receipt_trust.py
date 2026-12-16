"""Receipts state key trust the way verify decides it.

- A receipt never says VERIFIED_LIMITED without naming the limitation.
- ``trust.trusted`` is true only for a key a revocation list names as active.
- A revoked key, or a key that --require-trusted-key refuses, gives FAIL and
  exit 2 for --artifact and --manifest alike, as verify does.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from specora_verify.canonical import canonical_json_bytes
from specora_verify.cli import main
from specora_verify.hash import compute_manifest_hash, sha256_hex

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from specora_verify.fingerprint import compute_key_fingerprint  # noqa: E402


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


@pytest.fixture
def key(tmp_path):
    k = ed.Ed25519PrivateKey.generate()
    pem = tmp_path / "key.pem"
    pem.write_bytes(
        k.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, pem, compute_key_fingerprint(raw)


def _rev_list(tmp_path: Path, fingerprint: str, status: str | None) -> Path:
    keys = []
    if status is not None:
        keys.append(
            {
                "derived_key_id": f"spk-{fingerprint[:16]}",
                "fingerprint_sha256": fingerprint,
                "status": status,
            }
        )
    path = tmp_path / "rev.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-01-01T00:00:00Z",
                "authority": "example",
                "keys": keys,
            }
        )
    )
    return path


def _artifact_flags(tmp_path: Path, k, pem: Path) -> list[str]:
    payload = {"records": [{"id": "r1", "decision": "allow"}]}
    artifact = tmp_path / "a.json"
    artifact.write_text(json.dumps(payload))
    sig = tmp_path / "a.sig"
    sig.write_text(base64.b64encode(k.sign(compute_manifest_hash(payload).encode())).decode())
    return ["--artifact", str(artifact), "--signature", str(sig), "--public-key", str(pem)]


def _manifest_flags(tmp_path: Path, k, pem: Path) -> list[str]:
    body = {"schema_version": "1.1.0", "artifacts": [{"name": "a", "sha256": "0" * 64}]}
    digest = sha256_hex(canonical_json_bytes(body))
    manifest = {
        **body,
        "signing": {
            "manifest_sha256": digest,
            "signature_b64": base64.b64encode(k.sign(digest.encode())).decode(),
        },
    }
    path = tmp_path / "m.json"
    path.write_text(json.dumps(manifest))
    return ["--manifest", str(path), "--public-key", str(pem)]


# status in the list (None: no list, "unlisted": a list without the key),
# --require-trusted-key, then expected exit, verdict, limitations, trusted.
CASES = [
    (None, False, 1, "VERIFIED_LIMITED", ["key_trust_unknown"], False),
    ("unlisted", False, 1, "VERIFIED_LIMITED", ["key_trust_unknown"], False),
    ("unlisted", True, 2, "FAILED", [], False),
    ("active", False, 0, "VERIFIED", [], True),
    ("active", True, 0, "VERIFIED", [], True),
    ("retired", False, 1, "VERIFIED_LIMITED", ["key_retired"], False),
    ("retired", True, 2, "FAILED", [], False),
    ("revoked", False, 2, "FAILED", [], False),
    ("revoked", True, 2, "FAILED", [], False),
]


@pytest.mark.parametrize("kind", ["artifact", "manifest"])
@pytest.mark.parametrize(("status", "require", "code", "verdict", "limitations", "trusted"), CASES)
def test_receipt_trust(
    kind, status, require, code, verdict, limitations, trusted, key, tmp_path, capsys
):
    k, pem, fingerprint = key
    flags = (_artifact_flags if kind == "artifact" else _manifest_flags)(tmp_path, k, pem)
    trust: list[str] = []
    if status is not None:
        listed = None if status == "unlisted" else status
        trust = ["--revocation-list", str(_rev_list(tmp_path, fingerprint, listed))]
    if require:
        trust.append("--require-trusted-key")

    out_file = tmp_path / "r.json"
    emit_code, out = _run([*trust, "emit-receipt", *flags, "--out", str(out_file)], capsys)
    verification = json.loads(out_file.read_text())["verification"]

    assert emit_code == code, out
    assert verification["verdict"] == verdict, verification
    assert verification["limitations"] == limitations, verification
    assert verification["trust"]["trusted"] is trusted, verification
    if verification["verdict"] == "VERIFIED_LIMITED":
        assert verification["limitations"], verification

    if kind == "artifact":
        verify_code, out = _run([*trust, "verify", *flags], capsys)
        assert verify_code == emit_code, out


@pytest.mark.parametrize("require", [False, True])
def test_unsigned_manifest_with_revoked_key_fails(require, key, tmp_path, capsys):
    """The key is refused even when the manifest carries no signature to check."""
    k, pem, fingerprint = key
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps({"schema_version": "1.1.0", "artifacts": []}))
    trust = ["--revocation-list", str(_rev_list(tmp_path, fingerprint, "revoked"))]
    if require:
        trust.append("--require-trusted-key")
    out_file = tmp_path / "r.json"
    code, out = _run(
        [
            *trust,
            "emit-receipt",
            "--manifest",
            str(manifest),
            "--public-key",
            str(pem),
            "--out",
            str(out_file),
        ],
        capsys,
    )
    verification = json.loads(out_file.read_text())["verification"]
    assert code == 2, out
    assert verification["result"] == "FAIL", verification
    assert verification["trust"]["trusted"] is False
