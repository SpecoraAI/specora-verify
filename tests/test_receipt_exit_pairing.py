"""A receipt never contradicts the exit code of the run that wrote it.

Every command with --emit-receipt is run in passing, limited and failing
cases, with and without --ci and a key pin. Each receipt must carry the
verdict and limitations the run reported, and the key source when a key
was used.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from specora_verify.cli import main  # noqa: E402
from specora_verify.fingerprint import compute_key_fingerprint  # noqa: E402
from specora_verify.validators.registry import derive_registry_key_id  # noqa: E402
from tests.test_fail_closed import GENESIS, _anchor, _anchor_dirs, _latest  # noqa: E402
from tests.test_registry_key_id import _signed_snapshot  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "witness"

EXIT_FOR = {"VERIFIED": 0, "VERIFIED_LIMITED": 1, "FAILED": 2, "NO_EVIDENCE": 2}
EXIT_FOR.update({"NOT_VERIFIED": 3, "ERROR": 3})


def _run(argv: list[str], capsys) -> int:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    capsys.readouterr()
    return int(exc.value.code or 0)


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
    return k, pem, raw


def _mirror_latest(tmp_path, k, pem, raw):
    return _latest(tmp_path, _anchor(1, GENESIS, k)), True


def _mirror_anchors(tmp_path, k, pem, raw):
    first = _anchor(1, GENESIS, k)
    return _anchor_dirs(tmp_path, [first, _anchor(2, first["anchor_hash"], k)]), True


def _registry(tmp_path, k, pem, raw):
    snap = _signed_snapshot(tmp_path, k, derive_registry_key_id(raw))
    return ["registry", "verify", str(snap)], True


def _registry_chain(tmp_path, k, pem, raw):
    snap = _signed_snapshot(tmp_path, k, derive_registry_key_id(raw))
    chain = tmp_path / "chain"
    chain.mkdir()
    shutil.copy(snap, chain / "registry-v1.json")
    return ["registry", "verify-chain", str(chain)], True


COMMANDS = {
    "mirror verify-latest": (_mirror_latest, "--skip-signatures"),
    "mirror verify-anchors": (_mirror_anchors, "--skip-signatures"),
    "registry verify": (_registry, "--dangerously-skip-signature"),
    "registry verify-chain": (_registry_chain, "--dangerously-skip-signature"),
}


def _check_pairing(receipt_path: Path, code: int, *, ci: bool, accepted_limit: bool) -> dict:
    assert receipt_path.exists(), "no receipt written"
    receipt = json.loads(receipt_path.read_text())
    verdict = receipt.get("verdict")
    limitations = receipt.get("limitations")
    assert verdict in EXIT_FOR, receipt
    assert isinstance(limitations, list), receipt
    expected = EXIT_FOR[verdict]
    if verdict == "VERIFIED_LIMITED" and accepted_limit:
        expected = 0
    if ci and expected == 1:
        expected = 2
    assert code == expected, f"exit {code} but receipt says {verdict} {limitations}"
    assert bool(limitations) == (verdict == "VERIFIED_LIMITED"), receipt
    nested = receipt.get("result") or {}
    if isinstance(nested, dict) and "verdict" in nested:
        assert nested["verdict"] == verdict, receipt
        assert nested["limitations"] == limitations, receipt
    return receipt


@pytest.mark.parametrize("command", sorted(COMMANDS))
@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("pin", ["none", "right", "wrong"])
def test_receipt_matches_exit_with_a_key(command, ci, pin, key, tmp_path, capsys):
    k, pem, raw = key
    make, _ = COMMANDS[command]
    argv, _uses_key = make(tmp_path, k, pem, raw)
    receipt = tmp_path / "receipt.json"
    full = [*(["--ci"] if ci else []), *argv, "--public-key", str(pem)]
    if pin == "right":
        full += ["--expect-fingerprint", compute_key_fingerprint(raw)]
    elif pin == "wrong":
        full += ["--expect-fingerprint", "ab" * 32]
    full += ["--emit-receipt", str(receipt)]
    code = _run(full, capsys)
    if pin == "wrong":
        assert code == 2
        assert not receipt.exists()
        return
    data = _check_pairing(receipt, code, ci=ci, accepted_limit=False)
    assert data["key_source"]["pinned_trust_anchor_checked"] is (pin == "right")
    assert data["key_source"]["key_fingerprint_sha256"] == compute_key_fingerprint(raw)
    if pin == "none":
        assert data["verdict"] == "VERIFIED_LIMITED"
        assert "key_not_pinned" in data["limitations"]
    else:
        assert data["verdict"] == "VERIFIED"


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_receipt_matches_exit_without_a_key(command, key, tmp_path, capsys):
    k, pem, raw = key
    make, skip_flag = COMMANDS[command]
    argv, _ = make(tmp_path, k, pem, raw)
    receipt = tmp_path / "receipt.json"
    code = _run([*argv, "--emit-receipt", str(receipt)], capsys)
    data = _check_pairing(receipt, code, ci=False, accepted_limit=False)
    assert data["verdict"] == "VERIFIED_LIMITED"
    assert "key_source" not in data or data["key_source"] is None

    receipt.unlink()
    code = _run([*argv, skip_flag, "--emit-receipt", str(receipt)], capsys)
    data = _check_pairing(receipt, code, ci=False, accepted_limit=True)
    assert data["verdict"] == "VERIFIED_LIMITED"
    assert "signatures_not_checked" in data["limitations"]


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_receipt_matches_exit_when_the_signature_fails(command, key, tmp_path, capsys):
    k, pem, raw = key
    make, _ = COMMANDS[command]
    argv, _ = make(tmp_path, k, pem, raw)
    other = ed.Ed25519PrivateKey.generate()
    other_pem = tmp_path / "other.pem"
    other_pem.write_bytes(
        other.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    receipt = tmp_path / "receipt.json"
    code = _run([*argv, "--public-key", str(other_pem), "--emit-receipt", str(receipt)], capsys)
    assert code == 2
    if receipt.exists():
        _check_pairing(receipt, code, ci=False, accepted_limit=False)


def _witness_argv(tmp_path: Path, names: list[str]) -> list[str]:
    statements = tmp_path / "statements"
    statements.mkdir()
    for name in names:
        shutil.copy(FIXTURES / "statements" / name, statements / name)
    return [
        "witness",
        "verify-network",
        "--statements-dir",
        str(statements),
        "--registry",
        str(FIXTURES / "registry-valid.json"),
        "--min-witnesses",
        "2",
        "--dangerously-skip-signature",
    ]


def test_witness_network_receipt_matches_exit(tmp_path, capsys):
    argv = _witness_argv(
        tmp_path, ["witness-alpha.json", "witness-beta.json", "witness-gamma.json"]
    )
    receipt = tmp_path / "receipt.json"
    code = _run([*argv, "--emit-receipt", str(receipt)], capsys)
    data = _check_pairing(receipt, code, ci=False, accepted_limit=True)
    assert data["verdict"] == "VERIFIED_LIMITED"
    assert "signatures_not_checked" in data["limitations"]


@pytest.mark.parametrize("status", [None, "active", "revoked"])
@pytest.mark.parametrize("kind", ["artifact", "manifest", "hash_only"])
def test_emit_receipt_matches_exit(kind, status, tmp_path, capsys):
    from tests.test_receipt_trust import _artifact_flags, _manifest_flags, _rev_list

    k = ed.Ed25519PrivateKey.generate()
    pem = tmp_path / "key.pem"
    pem.write_bytes(
        k.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fingerprint = compute_key_fingerprint(raw)
    if kind == "manifest":
        flags = _manifest_flags(tmp_path, k, pem)
    else:
        flags = _artifact_flags(tmp_path, k, pem)
    if kind == "hash_only":
        flags = [*flags[:2], "--allow-hash-only"]
    trust = []
    if kind != "hash_only" and status is not None:
        trust = ["--revocation-list", str(_rev_list(tmp_path, fingerprint, status))]
    out = tmp_path / "receipt.json"
    code = _run([*trust, "emit-receipt", *flags, "--out", str(out)], capsys)
    receipt = json.loads(out.read_text())["verification"]
    verdict, limitations = receipt["verdict"], receipt["limitations"]
    expected = EXIT_FOR[verdict]
    if kind == "hash_only":
        expected = 0  # --allow-hash-only accepts the named limitation
    assert code == expected, (code, verdict, limitations)
    assert bool(limitations) == (verdict == "VERIFIED_LIMITED")


@pytest.mark.parametrize("command", ["registry verify", "registry verify-chain"])
def test_registry_receipt_without_a_key_names_the_unchecked_signature(
    command, key, tmp_path, capsys
):
    k, pem, raw = key
    make, _ = COMMANDS[command]
    argv, _ = make(tmp_path, k, pem, raw)
    receipt = tmp_path / "receipt.json"
    code = _run([*argv, "--emit-receipt", str(receipt)], capsys)
    data = json.loads(receipt.read_text())
    assert code == 1
    assert data["verdict"] == "VERIFIED_LIMITED"
    assert data["limitations"] == ["signatures_not_checked"]
