"""Small-order and malformed Ed25519 public keys are refused wherever a key verifies.

With the key 01 00..00 and the signature 01 00..00 (64 bytes), Ed25519
verification succeeds for every message. Such a key, and the other seven
small-order points, must be refused before any signature is checked.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from specora_verify.weak_keys import weak_ed25519_key_reason

# The eight points of order dividing 8, in their canonical encodings.
SMALL_ORDER = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]
IDENTITY = bytes.fromhex(SMALL_ORDER[0])
IDENTITY_SIG = base64.b64encode(bytes([1]) + bytes(63)).decode()
# y = p, a non-canonical encoding of the point y = 0.
NON_CANONICAL = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"


@pytest.mark.parametrize("hex_key", SMALL_ORDER)
def test_small_order_points_are_refused(hex_key):
    assert weak_ed25519_key_reason(bytes.fromhex(hex_key)) is not None


def test_non_canonical_encoding_is_refused():
    assert weak_ed25519_key_reason(bytes.fromhex(NON_CANONICAL)) is not None


crypto = pytest.importorskip  # alias for readability below


def _ed():
    return crypto("cryptography.hazmat.primitives.asymmetric.ed25519")


def test_generated_keys_are_accepted():
    ed = _ed()
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    for _ in range(50):
        raw = (
            ed.Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        assert weak_ed25519_key_reason(raw) is None


def test_the_identity_key_really_verifies_any_message():
    """The attack this guards against: the backend alone accepts it."""
    ed = _ed()
    key = ed.Ed25519PublicKey.from_public_bytes(IDENTITY)
    key.verify(base64.b64decode(IDENTITY_SIG), b"any message at all")


@pytest.mark.parametrize("hex_key", SMALL_ORDER)
def test_load_public_key_refuses_small_order(hex_key):
    _ed()
    from specora_verify.errors import VerificationError
    from specora_verify.signature import load_public_key

    raw = bytes.fromhex(hex_key)
    for data, fmt in ((raw, "raw"), (base64.b64encode(raw), "base64")):
        with pytest.raises(VerificationError):
            load_public_key(data, fmt)


def test_verify_signature_refuses_identity_key():
    _ed()
    from specora_verify.signature import verify_signature

    result = verify_signature("a" * 64, IDENTITY_SIG, base64.b64encode(IDENTITY), "base64")
    assert not result.valid
    assert any("small order" in e for e in result.errors), result.errors


def _run(argv, capsys):
    from specora_verify.cli import main

    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    return excinfo.value.code, captured.out + captured.err


def test_verify_command_refuses_identity_key(tmp_path, capsys):
    _ed()
    artifact = tmp_path / "a.json"
    artifact.write_text(json.dumps({"records": [{"id": "r1", "decision": "allow"}]}))
    sig = tmp_path / "a.sig"
    sig.write_text(IDENTITY_SIG)
    key = tmp_path / "k.b64"
    key.write_text(base64.b64encode(IDENTITY).decode())
    code, out = _run(
        ["verify", "--artifact", str(artifact), "--signature", str(sig), "--public-key", str(key)],
        capsys,
    )
    assert code in (2, 3), out
    assert "small order" in out, out


def test_agent_identity_refuses_identity_issuer_key(tmp_path, capsys):
    _ed()
    sample = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample-bundle"
        / "sample-agent-identity.json"
    )
    cert = json.loads(sample.read_text())
    cert["subject"]["agent_id"] = "edited"
    cert["issuer_key_fingerprint"] = hashlib.sha256(IDENTITY).hexdigest()
    cert["signature"] = IDENTITY_SIG
    path = tmp_path / "cert.json"
    path.write_text(json.dumps(cert))
    code, out = _run(
        ["agent-identity", "verify", str(path), "--issuer-key-hex", IDENTITY.hex()], capsys
    )
    assert code != 0, out


def test_external_anchor_refuses_identity_key():
    _ed()
    from specora_verify.canonical import canonical_json_bytes
    from specora_verify.validators.external_anchor import verify_external_anchor

    body = {
        "schema_version": 1,
        "timestamp": "2026-03-01T00:00:00Z",
        "chain_head_index": 1,
        "chain_head_hash": "b" * 64,
        "chain_head_signature": "c2ln",
        "chain_head_key_id": "k",
        "previous_external_anchor_hash": "0" * 64,
    }
    anchor = {
        **body,
        "anchor_hash": hashlib.sha256(canonical_json_bytes(body)).hexdigest(),
        "anchor_signature": IDENTITY_SIG,
        "anchor_key_id": "k",
    }
    result = verify_external_anchor(anchor, IDENTITY, verify_signature=True)
    assert not result.valid
