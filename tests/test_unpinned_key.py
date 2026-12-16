"""A valid signature under a key the caller did not pin is VERIFIED_LIMITED.

These commands verify with a key the caller supplies. A valid signature
proves only that the holder of that key signed the input. Unless the caller
pins the key with --expect-fingerprint, the result is VERIFIED_LIMITED with
limitation ``key_not_pinned`` and exit 1 (2 under --ci), as ``verify`` does
for a key no revocation list names as active. A pinned key gives VERIFIED,
exit 0.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_fail_closed import (
    GENESIS,
    _anchor,
    _anchor_dirs,
    _enterprise_bundle_and_attestation,
    _latest,
    _sign_attestation,
    _write,
)

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from specora_verify.cli import main  # noqa: E402
from specora_verify.fingerprint import compute_key_fingerprint  # noqa: E402
from specora_verify.validators.registry import derive_registry_key_id  # noqa: E402
from tests.test_cli_agent_identity import PINNED_KEY_HEX, SAMPLE  # noqa: E402
from tests.test_registry_key_id import _signed_snapshot  # noqa: E402
from tests.test_verdicts import _chain  # noqa: E402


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
    return k, pem, raw, compute_key_fingerprint(raw)


def _certify(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
    path = _write(tmp_path / "att.json", attestation)
    sig = _sign_attestation(tmp_path, k, attestation)
    return [
        "certify",
        "verify",
        str(path),
        "--bundle",
        str(bundle),
        "--signature",
        str(sig),
        "--public-key",
        str(pem),
    ]


def _verify_log(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    log = tmp_path / "log.json"
    log.write_text(json.dumps(_chain(3, k)))
    return ["verify-log", "--log", str(log), "--public-key", str(pem)]


def _external_anchor(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    anchor = _write(tmp_path / "a.json", _anchor(1, GENESIS, k))
    return ["verify-external-anchor", str(anchor), "--public-key", str(pem)]


def _external_anchor_chain(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    first = _anchor(1, GENESIS, k)
    second = _anchor(2, first["anchor_hash"], k)
    directory = tmp_path / "chain"
    directory.mkdir()
    _write(directory / "anchor-0001.json", first)
    _write(directory / "anchor-0002.json", second)
    return ["verify-external-anchor-chain", str(directory), "--public-key", str(pem)]


def _mirror_latest(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    return [*_latest(tmp_path, _anchor(1, GENESIS, k)), "--public-key", str(pem)]


def _mirror_anchors(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    first = _anchor(1, GENESIS, k)
    second = _anchor(2, first["anchor_hash"], k)
    return [*_anchor_dirs(tmp_path, [first, second]), "--public-key", str(pem)]


def _registry(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    snap = _signed_snapshot(tmp_path, k, derive_registry_key_id(raw))
    return ["registry", "verify", str(snap), "--public-key", str(pem)]


COMMANDS = {
    "certify verify": _certify,
    "verify-log": _verify_log,
    "verify-external-anchor": _external_anchor,
    "verify-external-anchor-chain": _external_anchor_chain,
    "mirror verify-latest": _mirror_latest,
    "mirror verify-anchors": _mirror_anchors,
    "registry verify": _registry,
}


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_unpinned_key_is_limited(command, key, tmp_path, capsys):
    k, pem, raw, _ = key
    argv = COMMANDS[command](tmp_path, k, pem, raw)
    code, out = _run(argv, capsys)
    assert code == 1, out
    assert "VERIFIED_LIMITED" in out, out
    assert "key_not_pinned" in out or "key NOT pinned" in out, out


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_unpinned_key_fails_under_ci(command, key, tmp_path, capsys):
    k, pem, raw, _ = key
    code, out = _run(["--ci", *COMMANDS[command](tmp_path, k, pem, raw)], capsys)
    assert code == 2, out


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_unpinned_key_json_names_the_limitation(command, key, tmp_path, capsys):
    k, pem, raw, _ = key
    code, out = _run(["--format", "json", *COMMANDS[command](tmp_path, k, pem, raw)], capsys)
    assert code == 1, out
    data, _ = json.JSONDecoder().raw_decode(out.lstrip())
    assert data.get("verdict") == "VERIFIED_LIMITED", out
    assert "key_not_pinned" in data.get("limitations", []), out
    assert data["key_source"]["pinned_trust_anchor_checked"] is False


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_pinned_key_is_verified(command, key, tmp_path, capsys):
    k, pem, raw, fingerprint = key
    argv = [*COMMANDS[command](tmp_path, k, pem, raw), "--expect-fingerprint", fingerprint]
    code, out = _run(argv, capsys)
    assert code == 0, out
    code, out = _run(["--ci", *argv], capsys)
    assert code == 0, out


def test_agent_identity_unpinned_and_pinned(capsys):
    code, out = _run(
        ["agent-identity", "verify", str(SAMPLE), "--issuer-key-hex", PINNED_KEY_HEX], capsys
    )
    assert code == 1, out
    assert "VERIFIED_LIMITED" in out, out
    fingerprint = compute_key_fingerprint(bytes.fromhex(PINNED_KEY_HEX))
    code, out = _run(
        [
            "agent-identity",
            "verify",
            str(SAMPLE),
            "--issuer-key-hex",
            PINNED_KEY_HEX,
            "--expect-fingerprint",
            fingerprint,
        ],
        capsys,
    )
    assert code == 0, out


def _registry_chain(tmp_path: Path, k, pem: Path, raw: bytes) -> list[str]:
    import shutil

    snap = _signed_snapshot(tmp_path, k, derive_registry_key_id(raw))
    chain = tmp_path / "regchain"
    chain.mkdir()
    shutil.copy(snap, chain / "registry-v1.json")
    return ["registry", "verify-chain", str(chain), "--public-key", str(pem)]


@pytest.mark.parametrize("command", [*sorted(COMMANDS), "registry verify-chain"])
def test_pinned_key_json_carries_the_verdict(command, key, tmp_path, capsys):
    k, pem, raw, fingerprint = key
    make = COMMANDS.get(command, _registry_chain)
    argv = ["--format", "json", *make(tmp_path, k, pem, raw), "--expect-fingerprint", fingerprint]
    code, out = _run(argv, capsys)
    assert code == 0, out
    data, _ = json.JSONDecoder().raw_decode(out.lstrip())
    assert data.get("verdict") == "VERIFIED", out
    assert data.get("limitations") == [], out


def test_skip_signature_on_external_anchor_is_refused_under_ci(key, tmp_path, capsys):
    k, pem, raw, _ = key
    anchor = _write(tmp_path / "a.json", _anchor(1, GENESIS, k))
    code, out = _run(["verify-external-anchor", str(anchor), "--skip-signature"], capsys)
    assert code == 0, out
    code, out = _run(["--ci", "verify-external-anchor", str(anchor), "--skip-signature"], capsys)
    assert code == 3, out
    assert "SKIP_SIGNATURE_IN_CI" in out or "cannot be used with --ci" in out, out
