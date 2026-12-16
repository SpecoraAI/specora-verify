"""Verdicts and exit codes.

A passing result must mean something was checked:
- zero items checked is NO_EVIDENCE (exit 2), never a pass;
- a check that could not run because ``cryptography`` is missing is
  NOT_VERIFIED (exit 3), never a pass or a warning;
- a bundle is reported as integrity-checked but NOT authenticated;
- an internal error or a usage error exits 3, also under ``--ci``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from specora_verify.canonical import canonical_json_bytes
from specora_verify.cli import main
from specora_verify.validators.bundle import verify_bundle
from specora_verify.validators.chain import verify_chain

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    code = excinfo.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


def _zip(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


ROWS = b'{"id":1}\n{"id":2}\n'


def _manifest(*names_and_data: tuple[str, bytes]) -> bytes:
    return json.dumps(
        {
            "schema_version": "1.1.0",
            "artifacts": [
                {"name": n, "sha256": _sha(d), "size_bytes": len(d)} for n, d in names_and_data
            ],
        }
    ).encode()


# ---------------------------------------------------------------------------
# bundle verify
# ---------------------------------------------------------------------------


class TestBundleVerdicts:
    def test_integrity_ok_is_limited_not_authenticated(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [("manifest.json", _manifest(("rows.ndjson", ROWS))), ("rows.ndjson", ROWS)],
        )
        result = verify_bundle(bundle)
        assert result.valid
        assert result.authenticated is False
        assert result.verdict == "VERIFIED_LIMITED"
        assert result.limitations == ["not_authenticated"]
        assert result.artifacts_checked == 1

        code, out = _run(["bundle", "verify", str(bundle)], capsys)
        assert code == 1
        assert "NOT authenticated" in out
        assert "Artifacts Checked: 1" in out

    def test_allow_unauthenticated_exits_zero_and_still_says_so(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [("manifest.json", _manifest(("rows.ndjson", ROWS))), ("rows.ndjson", ROWS)],
        )
        code, out = _run(["bundle", "verify", "--allow-unauthenticated", str(bundle)], capsys)
        assert code == 0
        assert "NOT authenticated" in out

    def test_ci_maps_unauthenticated_to_fail(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [("manifest.json", _manifest(("rows.ndjson", ROWS))), ("rows.ndjson", ROWS)],
        )
        code, _ = _run(["--ci", "bundle", "verify", str(bundle)], capsys)
        assert code == 2

    @pytest.mark.parametrize(
        "manifest",
        [b'{"schema_version":"1.1.0","artifacts":[]}', b'{"schema_version":"1.1.0"}'],
        ids=["empty-list", "no-artifacts-key"],
    )
    def test_zero_artifacts_is_no_evidence(self, tmp_path, capsys, manifest):
        bundle = _zip(tmp_path / "b.zip", [("manifest.json", manifest)])
        result = verify_bundle(bundle)
        assert result.valid is False
        assert result.verdict == "NO_EVIDENCE"
        assert result.artifacts_checked == 0

        code, out = _run(["bundle", "verify", str(bundle)], capsys)
        assert code == 2
        assert "NO_EVIDENCE" in out
        # The opt-in for unauthenticated bundles does not cover empty ones.
        code, _ = _run(["bundle", "verify", "--allow-unauthenticated", str(bundle)], capsys)
        assert code == 2

    def test_unlisted_file_fails(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [
                ("manifest.json", _manifest(("rows.ndjson", ROWS))),
                ("rows.ndjson", ROWS),
                ("notes.txt", b"not in the manifest"),
            ],
        )
        result = verify_bundle(bundle)
        assert result.verdict == "FAILED"
        assert result.unlisted_entries == ["notes.txt"]
        code, _ = _run(["bundle", "verify", "--allow-unauthenticated", str(bundle)], capsys)
        assert code == 2

    def test_listed_file_missing_from_archive_fails(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [
                ("manifest.json", _manifest(("rows.ndjson", ROWS), ("more.ndjson", b"x"))),
                ("rows.ndjson", ROWS),
            ],
        )
        result = verify_bundle(bundle)
        assert result.verdict == "FAILED"
        assert result.artifacts_checked == 2
        assert result.artifacts_failed == 1
        code, _ = _run(["bundle", "verify", "--allow-unauthenticated", str(bundle)], capsys)
        assert code == 2

    def test_directory_entries_are_not_unlisted_files(self, tmp_path):
        bundle = _zip(
            tmp_path / "b.zip",
            [
                ("manifest.json", _manifest(("data/rows.ndjson", ROWS))),
                ("data/", b""),
                ("data/rows.ndjson", ROWS),
            ],
        )
        assert verify_bundle(bundle).verdict == "VERIFIED_LIMITED"

    @pytest.mark.parametrize(
        "manifest",
        [b"[]", b'{"artifacts":"rows.ndjson"}', b'{"artifacts":["rows.ndjson"]}'],
        ids=["array", "artifacts-string", "artifact-not-object"],
    )
    def test_malformed_manifest_fails_without_crashing(self, tmp_path, capsys, manifest):
        bundle = _zip(tmp_path / "b.zip", [("manifest.json", manifest), ("rows.ndjson", ROWS)])
        assert verify_bundle(bundle).verdict == "FAILED"
        code, out = _run(["bundle", "verify", str(bundle)], capsys)
        assert code == 2
        assert "Traceback" not in out

    def test_json_output_states_verdict_and_count(self, tmp_path, capsys):
        bundle = _zip(
            tmp_path / "b.zip",
            [("manifest.json", _manifest(("rows.ndjson", ROWS))), ("rows.ndjson", ROWS)],
        )
        code, out = _run(["--format", "json", "bundle", "verify", str(bundle)], capsys)
        data = json.loads(out)
        assert code == 1
        assert data["verdict"] == "VERIFIED_LIMITED"
        assert data["limitations"] == ["not_authenticated"]
        assert data["authenticated"] is False
        assert data["artifacts_checked"] == 1


# ---------------------------------------------------------------------------
# verify-log
# ---------------------------------------------------------------------------


def _chain(n: int, private_key=None) -> list[dict]:
    entries = []
    prev = "0" * 64
    for i in range(n):
        payload = {
            "schema_version": 1,
            "index": i,
            "artifact_type": "bundle",
            "artifact_sha256": _sha(f"artifact-{i}".encode()),
            "previous_entry_hash": prev,
            "public_key_id": "test-key",
            "created_at": f"2026-01-01T00:00:0{i}Z",
        }
        entry_hash = _sha(canonical_json_bytes(payload))
        sig = (
            base64.b64encode(private_key.sign(entry_hash.encode())).decode()
            if private_key is not None
            else ""
        )
        entry = {k: v for k, v in payload.items() if k != "schema_version"}
        entry.update(entry_hash=entry_hash, signature_b64=sig)
        entries.append(entry)
        prev = entry_hash
    return entries


@pytest.fixture
def ed25519_key(tmp_path):
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization

    key = ed.Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pem_path = tmp_path / "key.pem"
    pem_path.write_bytes(pem)
    raw_hex = (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    return key, pem_path, raw_hex


class TestChainVerdicts:
    def test_empty_chain_is_no_evidence(self, tmp_path, capsys):
        log = tmp_path / "log.json"
        log.write_text("[]")
        code, out = _run(["verify-log", "--log", str(log)], capsys)
        assert code == 2
        assert "NO_EVIDENCE" in out

    def test_without_key_is_limited(self, tmp_path, capsys):
        log = tmp_path / "log.json"
        log.write_text(json.dumps(_chain(3)))
        result = verify_chain(_chain(3))
        assert result.valid
        assert result.verdict == "VERIFIED_LIMITED"
        assert result.signatures_checked == 0
        assert all(e.signature_valid is None for e in result.entry_results)

        code, out = _run(["verify-log", "--log", str(log)], capsys)
        assert code == 1
        assert "signatures were NOT checked" in out

    def test_with_key_every_signature_counted(self, tmp_path, capsys, ed25519_key):
        key, pem_path, _ = ed25519_key
        log = tmp_path / "log.json"
        log.write_text(json.dumps(_chain(3, key)))
        fingerprint = _sha(bytes.fromhex(_))
        code, out = _run(
            [
                "--format",
                "json",
                "verify-log",
                "--log",
                str(log),
                "--public-key",
                str(pem_path),
                "--expect-fingerprint",
                fingerprint,
            ],
            capsys,
        )
        data = json.loads(out)
        assert code == 0
        assert data["verdict"] == "VERIFIED"
        assert data["signatures_checked"] == 3

    def test_explicit_skip_exits_zero_but_is_labelled(self, tmp_path, capsys, ed25519_key):
        key, pem_path, _ = ed25519_key
        log = tmp_path / "log.json"
        log.write_text(json.dumps(_chain(2, key)))
        code, out = _run(
            [
                "verify-log",
                "--log",
                str(log),
                "--skip-signatures",
            ],
            capsys,
        )
        assert code == 0
        assert "VERIFIED_LIMITED" in out

    def test_wrongly_typed_entry_fails_without_crashing(self, tmp_path, capsys):
        entries = _chain(2)
        entries[1]["entry_hash"] = 7
        log = tmp_path / "log.json"
        log.write_text(json.dumps(entries))
        code, out = _run(["verify-log", "--log", str(log)], capsys)
        assert code == 2
        assert "Traceback" not in out


# ---------------------------------------------------------------------------
# Signature checks that did not run because no key or registry was supplied
# ---------------------------------------------------------------------------


class TestUncheckedSignatures:
    def test_registry_without_key_is_limited(self, capsys):
        snapshot = FIXTURES / "registry" / "snapshot-valid.json"
        code, out = _run(["registry", "verify", str(snapshot)], capsys)
        assert code == 1
        assert "signatures were NOT checked" in out

    def test_registry_chain_without_key_is_warn(self, capsys):
        code, _ = _run(["registry", "verify-chain", str(FIXTURES / "registry" / "chain")], capsys)
        assert code == 1

    def test_registry_explicit_skip_still_exits_zero(self, capsys):
        snapshot = FIXTURES / "registry" / "snapshot-valid.json"
        code, _ = _run(
            ["registry", "verify", str(snapshot), "--dangerously-skip-signature"], capsys
        )
        assert code == 0

    def test_witness_without_registry_is_limited(self, capsys):
        statement = FIXTURES / "witness" / "statement-valid.json"
        code, out = _run(["witness", "verify", str(statement)], capsys)
        assert code == 1
        assert "signatures were NOT checked" in out

    def test_witness_quorum_below_one_is_error(self, capsys):
        code, _ = _run(
            [
                "witness",
                "verify-network",
                "--statements-dir",
                str(FIXTURES / "witness" / "statements"),
                "--registry",
                str(FIXTURES / "witness" / "registry-valid.json"),
                "--min-witnesses",
                "0",
                "--dangerously-skip-signature",
            ],
            capsys,
        )
        assert code == 3

    def test_bundle_receipt_without_signature_is_warn(self, tmp_path, capsys):
        manifest = tmp_path / "m.json"
        manifest.write_text(json.dumps({"spec_id": "x", "artifacts": []}))
        code, out = _run(["emit-receipt", "--manifest", str(manifest)], capsys)
        assert code == 1
        assert "SIGNATURE_NOT_VERIFIED" in out


# ---------------------------------------------------------------------------
# Zero-record reader output
# ---------------------------------------------------------------------------


class TestZeroRecords:
    def test_read_refuses_empty_export(self, tmp_path, capsys):
        export = tmp_path / "ct.json"
        export.write_text(json.dumps({"Records": []}))
        out_path = tmp_path / "bundle.json"
        argv = ["read", "cloudtrail", "--input", str(export), "--key-id", "k"]
        code, out = _run([*argv, "--out", str(out_path)], capsys)
        assert code == 2
        assert "NO_EVIDENCE" in out
        assert not out_path.exists()

        code, _ = _run([*argv, "--out", str(out_path), "--allow-empty"], capsys)
        assert code == 0
        assert out_path.exists()

    def test_run_refuses_empty_export(self, tmp_path, capsys, ed25519_key):
        from cryptography.hazmat.primitives import serialization

        key, _, _ = ed25519_key
        priv = tmp_path / "signing.key"
        priv.write_text(
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ).hex()
        )
        export = tmp_path / "ct.json"
        export.write_text(json.dumps({"Records": []}))
        out_dir = tmp_path / "out"
        argv = [
            "run",
            "--provider",
            "cloudtrail",
            "--input",
            str(export),
            "--key-id",
            "k",
            "--private-key",
            str(priv),
            "--out",
            str(out_dir),
        ]
        code, out = _run(argv, capsys)
        assert code == 2
        assert "NO_EVIDENCE" in out
        assert not (out_dir / "payload.sig").exists()

    def test_verify_refuses_empty_evidence_bundle(self, tmp_path, capsys, ed25519_key):
        from specora_verify.hash import compute_manifest_hash

        key, pem_path, _ = ed25519_key
        payload = {"metadata": {"record_count": 0}, "records": []}
        artifact = tmp_path / "payload.json"
        artifact.write_text(json.dumps(payload))
        sig = tmp_path / "payload.sig"
        sig.write_text(base64.b64encode(key.sign(compute_manifest_hash(payload).encode())).decode())
        code, out = _run(
            [
                "verify",
                "--artifact",
                str(artifact),
                "--signature",
                str(sig),
                "--public-key",
                str(pem_path),
            ],
            capsys,
        )
        assert code == 2
        assert "NO_EVIDENCE" in out


# ---------------------------------------------------------------------------
# Missing optional dependency: checks must fail closed with NOT_VERIFIED
# ---------------------------------------------------------------------------

_BLOCK_CRYPTO = """
import sys

class _NoCrypto:
    def find_spec(self, name, path=None, target=None):
        root = name.split(".")[0]
        if root in ("cryptography", "nacl"):
            raise ImportError("blocked for this test: " + name)
        return None

sys.meta_path.insert(0, _NoCrypto())
for loaded in [m for m in sys.modules if m.split(".")[0] in ("cryptography", "nacl")]:
    del sys.modules[loaded]

from specora_verify.cli import main
main(sys.argv[1:])
"""


def _run_without_crypto(argv: list[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-c", _BLOCK_CRYPTO, *argv],
        capture_output=True,
        text=True,
        cwd=REPO,
        env=env,
        timeout=120,
    )


class TestMissingCrypto:
    def test_blocker_really_blocks(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                _BLOCK_CRYPTO.split("from specora_verify")[0] + "import cryptography",
            ],
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "blocked for this test" in proc.stderr

    def _assert_not_verified(self, proc: subprocess.CompletedProcess[str]) -> None:
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out
        assert "NOT_VERIFIED" in out
        assert "CRYPTO_MISSING" in out
        assert "Traceback" not in out

    def test_verify_log_with_key(self, tmp_path, ed25519_key):
        key, pem_path, _ = ed25519_key
        log = tmp_path / "log.json"
        log.write_text(json.dumps(_chain(3, key)))
        proc = _run_without_crypto(["verify-log", "--log", str(log), "--public-key", str(pem_path)])
        self._assert_not_verified(proc)

    def test_verify_log_with_key_under_ci(self, tmp_path, ed25519_key):
        key, pem_path, _ = ed25519_key
        log = tmp_path / "log.json"
        log.write_text(json.dumps(_chain(3, key)))
        proc = _run_without_crypto(
            ["--ci", "verify-log", "--log", str(log), "--public-key", str(pem_path)]
        )
        self._assert_not_verified(proc)

    def test_registry_verify_with_key(self, ed25519_key):
        _, pem_path, _ = ed25519_key
        snapshot = FIXTURES / "registry" / "snapshot-valid.json"
        proc = _run_without_crypto(
            ["registry", "verify", str(snapshot), "--public-key", str(pem_path)]
        )
        self._assert_not_verified(proc)

    def test_registry_verify_chain_with_key(self, ed25519_key):
        _, pem_path, _ = ed25519_key
        proc = _run_without_crypto(
            [
                "registry",
                "verify-chain",
                str(FIXTURES / "registry" / "chain"),
                "--public-key",
                str(pem_path),
            ]
        )
        self._assert_not_verified(proc)

    def test_witness_verify_with_registry(self):
        proc = _run_without_crypto(
            [
                "witness",
                "verify",
                str(FIXTURES / "witness" / "statement-valid.json"),
                "--registry",
                str(FIXTURES / "witness" / "registry-valid.json"),
            ]
        )
        self._assert_not_verified(proc)

    def test_witness_network(self):
        proc = _run_without_crypto(
            [
                "witness",
                "verify-network",
                "--statements-dir",
                str(FIXTURES / "witness" / "statements"),
                "--registry",
                str(FIXTURES / "witness" / "registry-valid.json"),
            ]
        )
        self._assert_not_verified(proc)

    def test_external_anchor_with_key(self, tmp_path, ed25519_key):
        from specora_verify.validators.external_anchor import _build_anchor_payload_for_hash

        key, pem_path, _ = ed25519_key
        anchor = {
            "schema_version": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "chain_head_index": 0,
            "chain_head_hash": _sha(b"head"),
            "chain_head_signature": base64.b64encode(b"\x00" * 64).decode(),
            "chain_head_key_id": "test-key",
            "previous_external_anchor_hash": "0" * 64,
            "anchor_key_id": "test-key",
        }
        anchor["anchor_hash"] = _sha(canonical_json_bytes(_build_anchor_payload_for_hash(anchor)))
        anchor["anchor_signature"] = base64.b64encode(
            key.sign(anchor["anchor_hash"].encode())
        ).decode()
        path = tmp_path / "anchor.json"
        path.write_text(json.dumps(anchor))

        # With crypto the same anchor verifies.
        # Unpinned, a valid signature is VERIFIED_LIMITED (exit 1).
        with pytest.raises(SystemExit) as excinfo:
            main(["verify-external-anchor", str(path), "--public-key", str(pem_path)])
        assert excinfo.value.code == 1

        proc = _run_without_crypto(
            ["verify-external-anchor", str(path), "--public-key", str(pem_path)]
        )
        self._assert_not_verified(proc)

    def test_agent_identity(self, tmp_path, ed25519_key):
        key, _, raw_hex = ed25519_key
        cert = {
            "format": "specora-aid-cert-v1",
            "issuer": "test-issuer",
            "issuer_key_fingerprint": _sha(bytes.fromhex(raw_hex)),
            "issued_at": "2026-01-01T00:00:00Z",
            "not_after": "2099-01-01T00:00:00Z",
            "principal": {"id": "agent-1", "public_key": "ab" * 32},
            "subject": {"agent_id": "agent-1", "org_id": "org-1"},
        }
        cert["signature"] = base64.b64encode(key.sign(canonical_json_bytes(cert))).decode()
        path = tmp_path / "cert.json"
        path.write_text(json.dumps(cert))

        with pytest.raises(SystemExit) as excinfo:
            main(["agent-identity", "verify", str(path), "--issuer-key-hex", raw_hex])
        assert excinfo.value.code == 1  # valid signature, key not pinned

        proc = _run_without_crypto(
            ["agent-identity", "verify", str(path), "--issuer-key-hex", raw_hex]
        )
        self._assert_not_verified(proc)

    def test_reader_upstream_signatures_with_key(self, tmp_path):
        out_path = tmp_path / "bundle.json"
        proc = _run_without_crypto(
            [
                "read",
                "anthropic",
                "--input",
                str(FIXTURES / "anthropic" / "minimal-valid.jsonl"),
                "--key-id",
                "k",
                "--public-key",
                str(FIXTURES / "anthropic" / "keys" / "public.hex"),
                "--out",
                str(out_path),
            ]
        )
        self._assert_not_verified(proc)
        assert not out_path.exists()

    def test_emit_receipt_with_key(self, tmp_path, ed25519_key):
        _, pem_path, _ = ed25519_key
        manifest = tmp_path / "m.json"
        manifest.write_text(json.dumps({"spec_id": "x"}))
        proc = _run_without_crypto(
            ["emit-receipt", "--manifest", str(manifest), "--public-key", str(pem_path)]
        )
        self._assert_not_verified(proc)


# ---------------------------------------------------------------------------
# Internal errors and usage errors
# ---------------------------------------------------------------------------


class TestErrorExitCodes:
    @pytest.mark.parametrize("ci", [False, True])
    def test_internal_error_exits_3(self, tmp_path, capsys, monkeypatch, ci):
        import specora_verify.cli as cli

        def boom(args):
            raise RuntimeError("simulated defect")

        monkeypatch.setattr(cli, "cmd_bundle_verify", boom)
        argv = ["--ci"] if ci else []
        code, out = _run([*argv, "bundle", "verify", str(tmp_path / "b.zip")], capsys)
        assert code == 3
        assert "INTERNAL_ERROR" in out
        assert "simulated defect" in out

    def test_internal_error_json(self, tmp_path, capsys, monkeypatch):
        import specora_verify.cli as cli

        monkeypatch.setattr(cli, "cmd_bundle_verify", lambda args: 1 / 0)
        code, out = _run(["--format", "json", "bundle", "verify", "x.zip"], capsys)
        assert code == 3
        assert json.loads(out)["verdict"] == "ERROR"

    def test_usage_error_exits_3(self, capsys):
        code, _ = _run(["bundle", "verify"], capsys)
        assert code == 3

    def test_unparseable_json_input_is_error_not_crash(self, tmp_path, capsys):
        bad = tmp_path / "bad.json"
        bad.write_bytes(b"\xff\xfe not utf-8")
        code, out = _run(["manifest", "verify", str(bad)], capsys)
        assert code == 3
        assert "PARSE_ERROR" in out
