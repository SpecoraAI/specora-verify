"""validate_bundle_v1_1 reports a bundle valid only when its outer signature verifies.

Trust model section 5.1: a certificate on a record is accepted only when the
certificate verifies AND the bundle's outer signature (wire spec 2.8) covers
the record. A certificate copied onto other record content, an unsigned
bundle and a bundle with no records are not valid.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding,
    PublicFormat,
)

from specora_verify.hash import compute_manifest_hash  # noqa: E402
from specora_verify.wire_spec import validate_bundle_v1_1  # noqa: E402

V11 = (
    Path(__file__).resolve().parents[1]
    / "specora_verify"
    / "vectors"
    / "canonical-bundle"
    / "with-agent-identity"
)
NOW = datetime(2026, 5, 15, 12, 0, 0, tzinfo=UTC)


def _load(name: str) -> dict:
    return json.loads((V11 / name).read_text(encoding="utf-8"))


ISSUER_HEX = _load("ISSUER.json")["issuer_public_key_hex"]


def _sign(bundle: dict, key: Ed25519PrivateKey) -> str:
    digest = compute_manifest_hash(bundle)
    return base64.b64encode(key.sign(digest.encode("utf-8"))).decode()


def _pub_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode()


@pytest.fixture
def signed():
    bundle = _load("canonical-bundle-with-identity-1.0.0.canonical.json")
    key = Ed25519PrivateKey.generate()
    return bundle, _sign(bundle, key), _pub_b64(key)


def _check(bundle: dict, sig: str | None, pub: str | None):
    return validate_bundle_v1_1(
        bundle,
        issuer_public_key_hex=ISSUER_HEX,
        signature_b64=sig,
        producer_public_key=pub,
        now=NOW,
    )


def test_signed_bundle_with_valid_certificate_is_valid(signed):
    bundle, sig, pub = signed
    result = _check(bundle, sig, pub)
    assert result.valid, result.reasons
    assert result.signature_checked and result.identities_valid


def test_unsigned_bundle_is_not_valid(signed):
    bundle, _, _ = signed
    result = _check(bundle, None, None)
    assert not result.valid
    assert not result.signature_checked
    assert result.identities_valid
    assert any("outer signature" in r for r in result.reasons), result.reasons


def test_certificate_moved_onto_other_record_content_fails(signed):
    bundle, sig, pub = signed
    bundle["records"][0]["decision"] = "changed after signing"
    result = _check(bundle, sig, pub)
    assert not result.valid
    assert result.identities_valid  # the certificate itself still verifies
    assert any("outer signature" in r for r in result.reasons), result.reasons


def test_signature_by_another_key_fails(signed):
    bundle, sig, _ = signed
    other = _pub_b64(Ed25519PrivateKey.generate())
    assert not _check(bundle, sig, other).valid


def test_half_of_the_signature_pair_is_not_valid(signed):
    bundle, sig, pub = signed
    assert not _check(bundle, sig, None).valid
    assert not _check(bundle, None, pub).valid


def test_bundle_with_no_records_is_not_valid():
    key = Ed25519PrivateKey.generate()
    bundle = {"records": []}
    result = _check(bundle, _sign(bundle, key), _pub_b64(key))
    assert not result.valid
    assert any("no records" in r for r in result.reasons), result.reasons
