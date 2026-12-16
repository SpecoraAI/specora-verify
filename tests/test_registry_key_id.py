"""registry verify refuses a snapshot whose registry_key_id names another key.

The registry_key_id is inside the signed hash, so it says which key the
registry operator signed with. A snapshot that names one key and verifies
under a different one is not what it claims to be.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators.registry import compute_registry_hash, derive_registry_key_id

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "registry" / "snapshot-valid.json"


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


def _raw(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _signed_snapshot(tmp_path: Path, key, key_id: str) -> Path:
    snap = json.loads(FIXTURE.read_text())
    snap["registry_key_id"] = key_id
    snap["registry_hash"] = compute_registry_hash(snap)
    snap["registry_signature"] = base64.b64encode(key.sign(snap["registry_hash"].encode())).decode()
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snap))
    return path


def _pem(tmp_path: Path, key) -> Path:
    path = tmp_path / "key.pem"
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


def test_matching_registry_key_id_passes(tmp_path, capsys):
    key = ed.Ed25519PrivateKey.generate()
    snap = _signed_snapshot(tmp_path, key, derive_registry_key_id(_raw(key)))
    pin = ["--expect-fingerprint", hashlib.sha256(_raw(key)).hexdigest()]
    code, out = _run(
        ["registry", "verify", str(snap), "--public-key", str(_pem(tmp_path, key)), *pin],
        capsys,
    )
    assert code == 0, out


def test_registry_key_id_of_another_key_fails(tmp_path, capsys):
    key = ed.Ed25519PrivateKey.generate()
    other = ed.Ed25519PrivateKey.generate()
    snap = _signed_snapshot(tmp_path, key, derive_registry_key_id(_raw(other)))
    code, out = _run(
        ["registry", "verify", str(snap), "--public-key", str(_pem(tmp_path, key))], capsys
    )
    assert code == 2, out
    assert "registry_key_id" in out, out


def test_chain_with_skipped_signatures_names_the_limitation(capsys):
    chain = Path(__file__).parent / "fixtures" / "registry" / "chain"
    code, out = _run(
        ["registry", "verify-chain", str(chain), "--dangerously-skip-signature"], capsys
    )
    assert code == 0, out
    assert "VERIFIED_LIMITED" in out, out
    assert "signatures were NOT checked" in out, out
