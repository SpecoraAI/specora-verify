"""The command sequences shown in README.md and docs/quickstart.md run as written."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "anthropic" / "minimal-valid.jsonl"


def _cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "specora_verify", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def signing_key(tmp_path) -> Path:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = tmp_path / "signing-key.pem"
    path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def test_documents_do_not_pipe_read_output_into_bundle_verify():
    for doc in ("README.md", "docs/quickstart.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        assert "--out bundle.sev" not in text
        assert "bundle verify bundle.sev" not in text


def test_readme_read_run_verify_sequence(tmp_path, signing_key):
    bundle_json = tmp_path / "bundle.json"
    read = _cli(
        "read",
        "anthropic",
        "--input",
        str(FIXTURE),
        "--key-id",
        "spk-abcd1234",
        "--out",
        str(bundle_json),
    )
    assert read.returncode == 0, read.stderr
    assert json.loads(bundle_json.read_text(encoding="utf-8"))["records"]

    bundle_dir = tmp_path / "bundle-dir"
    run = _cli(
        "run",
        "--provider",
        "anthropic",
        "--input",
        str(FIXTURE),
        "--key-id",
        "spk-abcd1234",
        "--private-key",
        str(signing_key),
        "--out",
        str(bundle_dir),
    )
    assert run.returncode == 0, run.stderr
    assert "verify with: specora-verify verify" in run.stderr

    verify = _cli(
        "verify",
        "--artifact",
        str(bundle_dir / "payload.json"),
        "--signature",
        str(bundle_dir / "payload.sig"),
        "--public-key",
        str(bundle_dir / "signing-key.pub"),
    )
    # No revocation list: the documented result is WARN with exit 1.
    assert verify.returncode == 1, verify.stdout + verify.stderr
    assert "Status:         WARN" in verify.stdout
    assert "supplied by the caller" in verify.stdout

    # A changed payload must not verify.
    payload = bundle_dir / "payload.json"
    payload.write_text(
        payload.read_text(encoding="utf-8").replace("anthropic", "anthropiX", 1),
        encoding="utf-8",
        newline="\n",
    )
    tampered = _cli(
        "verify",
        "--artifact",
        str(payload),
        "--signature",
        str(bundle_dir / "payload.sig"),
        "--public-key",
        str(bundle_dir / "signing-key.pub"),
    )
    assert tampered.returncode == 2


def test_readme_vector_cross_check():
    vector = ROOT / "specora_verify" / "vectors" / "manifest" / "proof-manifest-1.0.0.json"
    expected = (
        (vector.parent / "proof-manifest-1.0.0.sha256.txt").read_text(encoding="utf-8").strip()
    )
    out = _cli("canonicalize", str(vector))
    assert out.returncode == 0, out.stderr
    digest = hashlib.sha256(out.stdout.rstrip("\n").encode()).hexdigest()
    assert digest == expected
    for sub in ("manifest", "signature", "anchor"):
        assert (ROOT / "specora_verify" / "vectors" / sub).is_dir()


def test_readme_vectors_verify():
    out = _cli("vectors", "verify")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Status:         PASS" in out.stdout


def test_readme_signed_artifact_example(tmp_path):
    pytest.importorskip("cryptography")
    vec = ROOT / "specora_verify" / "vectors" / "signature" / "signed-artifact-001"
    verify = _cli(
        "verify",
        "--artifact",
        "artifact.json",
        "--signature",
        "signature.b64",
        "--public-key",
        "pubkey.pem",
        cwd=vec,
    )
    assert verify.returncode in (0, 1), verify.stdout + verify.stderr
    receipt = tmp_path / "receipt.json"
    emit = _cli(
        "emit-receipt",
        "--artifact",
        "artifact.json",
        "--signature",
        "signature.b64",
        "--public-key",
        "pubkey.pem",
        "--out",
        str(receipt),
        cwd=vec,
    )
    # Like verify, the receipt is WARN (exit 1) without a revocation list.
    assert emit.returncode == verify.returncode == 1, emit.stdout + emit.stderr
    assert json.loads(receipt.read_text(encoding="utf-8"))["verification"]["result"] == "WARN"


def test_quickstart_round_trip(tmp_path):
    from specora_verify.canonical import canonical_json_bytes

    out = tmp_path / "bundle-run-1.json"
    read = _cli(
        "read",
        "anthropic",
        "--input",
        str(FIXTURE),
        "--key-id",
        "spk-e1c8139bffc31826",
        "--out",
        str(out),
    )
    assert read.returncode == 0, read.stderr
    on_disk = out.read_bytes()
    assert on_disk.endswith(b"\n") and not on_disk.endswith(b"\n\n")
    assert on_disk[:-1] == canonical_json_bytes(json.loads(on_disk))


def test_quickstart_schema_step(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    out = tmp_path / "bundle.json"
    read = _cli(
        "read",
        "anthropic",
        "--input",
        str(FIXTURE),
        "--key-id",
        "spk-e1c8139bffc31826",
        "--out",
        str(out),
    )
    assert read.returncode == 0, read.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    payload["metadata"].pop("upstream_signatures", None)
    schema = json.loads(
        (ROOT / "docs" / "schemas" / "canonical-bundle-v1.1.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(payload, schema)


def test_quickstart_does_not_mention_missing_flags():
    text = (ROOT / "docs" / "quickstart.md").read_text(encoding="utf-8")
    assert "--sign " not in text
    assert "from specora_verify.canonical import canonicalize" not in text


def _readme_vector_commands() -> list[str]:
    import re

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    marker = "Each bundled vector set has its own command:"
    assert marker in text, "README no longer lists the vector commands"
    sentence = text.split(marker, 1)[1].split(". ", 1)[0]
    return sorted(set(re.findall(r"`((?:[a-z-]+ )*vectors verify)`", sentence)))


def test_readme_names_vector_commands() -> None:
    assert "vectors verify" in _readme_vector_commands()
    assert len(_readme_vector_commands()) >= 4


@pytest.mark.parametrize("command", _readme_vector_commands())
def test_every_vector_command_in_readme_passes(command: str) -> None:
    # The README tells users to stop if any of these prints FAIL, so each one
    # it names must pass on a clean install.
    proc = _cli(*command.split())
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "PASS" in proc.stdout


def test_stp_vectors_without_bundled_vectors_says_so(tmp_path) -> None:
    proc = _cli("stp", "vectors", "verify", "--vectors-dir", str(tmp_path / "absent"))
    assert proc.returncode == 3, proc.stdout + proc.stderr
    assert "--vectors-dir" in proc.stdout + proc.stderr


def test_out_of_band_tutorial_steps_as_written(tmp_path):
    """docs/tutorials/out-of-band-verification.md steps 3 to 5, run as written."""
    pytest.importorskip("cryptography")
    import secrets

    key = tmp_path / "signing.hex"
    key.write_text(secrets.token_hex(32))
    out_dir = tmp_path / "bundle-2026-q2"
    run = _cli(
        "run",
        "--provider",
        "anthropic",
        "--input",
        str(FIXTURE),
        "--key-id",
        "corp-auditor-2026-q2",
        "--private-key",
        str(key),
        "--out",
        str(out_dir),
    )
    assert run.returncode == 0, run.stdout + run.stderr
    verify = _cli(
        "verify",
        "--artifact",
        str(out_dir / "payload.json"),
        "--signature",
        str(out_dir / "payload.sig"),
        "--public-key",
        str(out_dir / "signing-key.pub"),
    )
    # The tutorial says: WARN and exit 1 without a revocation list.
    assert verify.returncode == 1, verify.stdout + verify.stderr
    assert "Status:         WARN" in verify.stdout
    text = (ROOT / "docs" / "tutorials" / "out-of-band-verification.md").read_text(encoding="utf-8")
    assert "prints `Status: WARN` and exits `1`" in text
    assert "and `verify` does not" not in text
