"""Input rules and honest reporting.

- bundle verify accepts only the bundle schema versions it implements;
- manifest verify enforces the consistency rules the wire spec implies;
- certify check and stp certify check never report a requirement as met;
- emit-receipt never treats a revocation check that could not run as passed;
- results that relied on a caller-supplied key say so, and
  --expect-fingerprint pins the key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.hash import compute_manifest_hash
from specora_verify.key_source import normalize_fingerprint, raw_ed25519_public_key
from specora_verify.validators.bundle import SUPPORTED_BUNDLE_SCHEMA_VERSIONS, verify_bundle
from specora_verify.validators.certification import TIER_REQUIREMENTS, check_certification_bundle
from specora_verify.validators.manifest import validate_manifest
from specora_verify.validators.stp_certification import (
    STP_TIER_REQUIREMENTS,
    check_stp_certification_bundle,
)

VECTORS = Path(__file__).resolve().parents[1] / "specora_verify" / "vectors"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    code = excinfo.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


def _vector(rel: str) -> dict:
    return json.loads((VECTORS / rel).read_text())


@pytest.fixture
def ed25519_key(tmp_path):
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization

    key = ed.Ed25519PrivateKey.generate()
    pem_path = tmp_path / "key.pem"
    pem_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, pem_path, hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# bundle verify: schema versions
# ---------------------------------------------------------------------------

ROWS = b'{"id":1}\n'


def _bundle(path: Path, manifest: dict | bytes) -> Path:
    data = manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode()
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", data)
        zf.writestr("rows.ndjson", ROWS)
    return path


ARTIFACTS = [
    {"name": "rows.ndjson", "sha256": hashlib.sha256(ROWS).hexdigest(), "size_bytes": len(ROWS)}
]


class TestBundleSchemaVersion:
    def test_supported_versions_are_explicit(self):
        assert SUPPORTED_BUNDLE_SCHEMA_VERSIONS == ("1.1.0",)

    def test_supported_version_is_checked(self, tmp_path):
        result = verify_bundle(
            _bundle(tmp_path / "b.zip", {"schema_version": "1.1.0", "artifacts": ARTIFACTS})
        )
        assert result.schema_version_supported is True
        assert result.verdict == "VERIFIED_LIMITED"

    @pytest.mark.parametrize(
        "manifest",
        [
            {"schema_version": "9.9.9", "artifacts": ARTIFACTS},
            {"schema_version": "1.0.0", "artifacts": ARTIFACTS},
            {"artifacts": ARTIFACTS},
            {"schema_version": 1, "artifacts": ARTIFACTS},
            {},
        ],
        ids=["unknown", "other-known-looking", "missing", "not-a-string", "empty-object"],
    )
    def test_unsupported_or_missing_version_fails(self, tmp_path, capsys, manifest):
        bundle = _bundle(tmp_path / "b.zip", manifest)
        result = verify_bundle(bundle)
        assert result.valid is False
        assert result.verdict == "FAILED"
        assert result.schema_version_supported is False
        assert result.artifacts_checked == 0
        assert any("schema_version" in e for e in result.errors)

        code, out = _run(["bundle", "verify", "--allow-unauthenticated", str(bundle)], capsys)
        assert code == 2
        assert "supported: 1.1.0" in out

    def test_repeated_manifest_key_fails(self, tmp_path):
        raw = (
            b'{"schema_version":"1.1.0","artifacts":[],"artifacts":'
            + json.dumps(ARTIFACTS).encode()
            + b"}"
        )
        result = verify_bundle(_bundle(tmp_path / "b.zip", raw))
        assert result.verdict == "FAILED"
        assert any("repeats the key 'artifacts'" in e for e in result.errors)


# ---------------------------------------------------------------------------
# manifest verify: consistency rules
# ---------------------------------------------------------------------------


class TestManifestConsistency:
    @pytest.mark.parametrize(
        "rel",
        [
            "manifest/proof-manifest-1.0.0.json",
            "manifest/attestation-manifest-1.0.0.json",
            "anchor/anchor-payload-1.0.0.json",
            "anchor-receipts/anchor-receipt-1.0.0.json",
        ],
    )
    def test_golden_vectors_pass(self, rel):
        result = validate_manifest(_vector(rel))
        assert result.valid, result.errors
        assert result.consistency_errors == []

    @pytest.mark.parametrize(
        "rel", ["manifest/proof-manifest-1.0.0.json", "manifest/attestation-manifest-1.0.0.json"]
    )
    def test_period_end_before_start_fails(self, rel):
        doc = _vector(rel)
        doc["period_start"], doc["period_end"] = doc["period_end"], doc["period_start"]
        result = validate_manifest(doc)
        assert not result.valid
        assert any("before period_start" in e for e in result.consistency_errors)

    def test_created_before_period_start_fails(self):
        doc = _vector("manifest/proof-manifest-1.0.0.json")
        doc["created_at"] = "2020-01-01T00:00:00Z"
        result = validate_manifest(doc)
        assert any("cannot be finalized" in e for e in result.consistency_errors)

    def test_impossible_calendar_date_fails(self):
        doc = _vector("manifest/proof-manifest-1.0.0.json")
        doc["period_start"] = "2026-02-30T00:00:00Z"
        result = validate_manifest(doc)
        assert any("real calendar date" in e for e in result.consistency_errors)

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"first_seq": 200, "last_seq": 100}, "less than first_seq"),
            ({"first_seq": 1, "last_seq": 10, "leaf_count": 11}, "exceeds"),
            ({"first_seq": 1, "last_seq": 10, "leaf_count": 0}, "is not empty"),
            ({"first_seq": None, "last_seq": 10}, "both be set or both be null"),
        ],
        ids=["reversed", "count-over-span", "zero-count-with-range", "half-null"],
    )
    def test_anchor_sequence_rules(self, change, message):
        doc = _vector("anchor/anchor-payload-1.0.0.json")
        doc.update(change)
        result = validate_manifest(doc)
        assert not result.valid
        assert any(message in e for e in result.consistency_errors)

    def test_anchor_without_sequence_range_is_refused(self):
        """The published schema allows only integer sequence numbers."""
        doc = _vector("anchor/anchor-payload-1.0.0.json")
        doc.update(first_seq=None, last_seq=None, leaf_count=0)
        assert not validate_manifest(doc).valid

    @pytest.mark.parametrize(
        ("rel", "field", "value"),
        [
            ("anchor/anchor-payload-1.0.0.json", "payload_schema_version", "9.9.9"),
            ("anchor/anchor-payload-1.0.0.json", "manifest_schema_version", "2.0.0"),
            ("anchor/anchor-payload-1.0.0.json", "manifest_spec_id", "other"),
            ("anchor/anchor-payload-1.0.0.json", "hash_algorithm", "md5"),
            ("anchor/anchor-payload-1.0.0.json", "ledger_hash_algorithm", "sha1"),
            ("anchor-receipts/anchor-receipt-1.0.0.json", "schema_version", "9.9.9"),
            ("anchor-receipts/anchor-receipt-1.0.0.json", "hash_algorithm", "md5"),
            ("anchor-receipts/anchor-receipt-1.0.0.json", "transparency_log_index", -1),
            ("anchor-receipts/anchor-receipt-1.0.0.json", "receipt_id", ""),
        ],
    )
    def test_declared_values_must_be_implemented(self, rel, field, value):
        doc = _vector(rel)
        doc[field] = value
        result = validate_manifest(doc)
        assert not result.valid
        assert any(field in e for e in result.errors)

    def test_receipt_requires_log_index(self):
        doc = _vector("anchor-receipts/anchor-receipt-1.0.0.json")
        del doc["transparency_log_index"]
        result = validate_manifest(doc)
        assert "transparency_log_index" in result.missing_fields

    def test_cli_rejects_repeated_key(self, tmp_path, capsys):
        text = json.dumps(_vector("manifest/proof-manifest-1.0.0.json"), indent=2)
        text = text.replace('"leaf_count": 4250', '"leaf_count": 1, "leaf_count": 4250')
        path = tmp_path / "m.json"
        path.write_text(text)
        code, out = _run(["manifest", "verify", str(path)], capsys)
        assert code == 2
        assert "DUPLICATE_KEY" in out

    def test_cli_rejects_non_object(self, tmp_path, capsys):
        path = tmp_path / "m.json"
        path.write_text("[]")
        code, out = _run(["manifest", "verify", str(path)], capsys)
        assert code == 2
        assert "NOT_AN_OBJECT" in out

    def test_cli_reports_consistency_errors_in_json(self, tmp_path, capsys):
        doc = _vector("manifest/proof-manifest-1.0.0.json")
        doc["period_start"], doc["period_end"] = doc["period_end"], doc["period_start"]
        path = tmp_path / "m.json"
        path.write_text(json.dumps(doc))
        code, out = _run(["--format", "json", "manifest", "verify", str(path)], capsys)
        assert code == 2
        assert json.loads(out)["consistency_errors"]


# ---------------------------------------------------------------------------
# certify check / stp certify check
# ---------------------------------------------------------------------------


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def _rcp_bundle(root: Path) -> Path:
    """An enterprise certification bundle assembled from the golden vectors."""
    _write(root / "meta.json", {"tier_requested": "enterprise"})
    _write(root / "proofs/proof-manifest.json", _vector("manifest/proof-manifest-1.0.0.json"))
    _write(
        root / "proofs/attestation-manifest.json",
        _vector("manifest/attestation-manifest-1.0.0.json"),
    )
    _write(root / "proofs/anchor-payload.json", _vector("anchor/anchor-payload-1.0.0.json"))
    _write(
        root / "proofs/anchor-receipt.json", _vector("anchor-receipts/anchor-receipt-1.0.0.json")
    )
    _write(root / "verification/specora-verify-output.json", {"status": "pass"})
    return root


class TestCertifyCheck:
    def test_consistent_bundle_reports_no_requirement_as_met(self, tmp_path, capsys):
        bundle = _rcp_bundle(tmp_path / "c")
        result = check_certification_bundle(bundle, "enterprise")
        assert result.verdict == "VERIFIED_LIMITED"
        assert result.limitations == ["requirements_not_verified"]
        assert result.requirements_met == []
        assert result.requirements_not_verified == TIER_REQUIREMENTS["enterprise"]
        assert set(result.artifact_checks.values()) == {"ok"}

        code, out = _run(
            ["certify", "check", "--tier", "enterprise", "--bundle", str(bundle)], capsys
        )
        assert code == 1
        assert "Requirements Verified: 0" in out
        assert "requirements NOT verified" in out
        assert "PASS" not in out

    def test_allow_flag_exits_zero_and_still_says_so(self, tmp_path, capsys):
        bundle = _rcp_bundle(tmp_path / "c")
        code, out = _run(
            [
                "certify",
                "check",
                "--tier",
                "enterprise",
                "--bundle",
                str(bundle),
                "--allow-unverified-requirements",
            ],
            capsys,
        )
        assert code == 0
        assert "requirements NOT verified" in out

    @pytest.mark.parametrize(
        ("artifact", "content", "message"),
        [
            ("proofs/proof-manifest.json", {}, "not a valid proof-manifest"),
            ("proofs/attestation-manifest.json", [], "must be a JSON object"),
            ("meta.json", {"tier_requested": "basic"}, "does not match"),
            ("verification/specora-verify-output.json", {"status": "fail"}, "not 'pass'"),
        ],
    )
    def test_artifact_content_is_checked(self, tmp_path, capsys, artifact, content, message):
        bundle = _rcp_bundle(tmp_path / "c")
        _write(bundle / artifact, content)
        result = check_certification_bundle(bundle, "enterprise")
        assert result.verdict == "FAILED"
        assert result.requirements_met == []
        assert any(message in e for e in result.errors)
        code, _ = _run(
            ["certify", "check", "--tier", "enterprise", "--bundle", str(bundle)], capsys
        )
        assert code == 2

    def test_anchor_must_reference_the_proof_manifest(self, tmp_path):
        bundle = _rcp_bundle(tmp_path / "c")
        proof = _vector("manifest/proof-manifest-1.0.0.json")
        proof["leaf_count"] = 1
        _write(bundle / "proofs/proof-manifest.json", proof)
        result = check_certification_bundle(bundle, "enterprise")
        assert result.verdict == "FAILED"
        assert any("is not the hash of proofs/proof-manifest.json" in e for e in result.errors)

    def test_attestation_lists_requirements_as_missing(self, tmp_path, capsys):
        bundle = _rcp_bundle(tmp_path / "c")
        out_path = tmp_path / "att.json"
        code, out = _run(
            [
                "certify",
                "attest",
                "--tier",
                "enterprise",
                "--bundle",
                str(bundle),
                "--integration-name",
                "example",
                "--integration-version",
                "1.0.0",
                "--issued-at",
                "2026-01-01T00:00:00Z",
                "--out",
                str(out_path),
            ],
            capsys,
        )
        assert code == 1
        attestation = json.loads(out_path.read_text())
        assert attestation["requirements_met"] == []
        assert attestation["requirements_missing"] == sorted(TIER_REQUIREMENTS["enterprise"])
        assert "does not test certification requirements" in attestation["notes"]


def _stp_bundle(tmp_path: Path, tier: str = "compatible") -> Path:
    from specora_verify.validators.stp_certification import (
        generate_stp_certification_scaffold,
    )

    root = tmp_path / "stp"
    generate_stp_certification_scaffold(root, tier, "example-adapter")
    # Complete the scaffold's sample responses so every sample validates.
    samples = root / "samples"
    for name, extra in {
        "agent-identity-response.json": {"trust_score": 50, "lifecycle_state": "active"},
        "execution-record-response.json": {"recorded": True},
    }.items():
        doc = json.loads((samples / name).read_text())
        doc["result"].update(extra)
        (samples / name).write_text(json.dumps(doc))
    output = root / "verification" / "specora-verify-output.json"
    output.write_text(
        json.dumps({"status": "pass", "requirements_checked": STP_TIER_REQUIREMENTS[tier]})
    )
    return root


class TestStpCertifyCheck:
    def test_self_listed_requirements_are_not_reported_as_met(self, tmp_path, capsys):
        bundle = _stp_bundle(tmp_path)
        result = check_stp_certification_bundle(bundle, "compatible")
        assert result.verdict == "VERIFIED_LIMITED", result.errors
        assert result.requirements_met == []
        assert result.requirements_not_verified == STP_TIER_REQUIREMENTS["compatible"]

        code, out = _run(
            ["stp", "certify", "check", "--tier", "compatible", "--bundle", str(bundle)], capsys
        )
        assert code == 1
        assert "Requirements Verified: 0" in out
        assert "PASS" not in out

    def test_sample_must_be_the_message_type_its_file_names(self, tmp_path):
        bundle = _stp_bundle(tmp_path)
        (bundle / "samples" / "execution-record-request.json").write_text("{}")
        result = check_stp_certification_bundle(bundle, "compatible")
        assert result.verdict == "FAILED"
        assert any("execution-record-request.json" in e for e in result.errors)

    def test_attest_exit_follows_bundle_check(self, tmp_path, capsys):
        bundle = _stp_bundle(tmp_path)
        out_path = tmp_path / "att.json"
        argv = [
            "stp",
            "certify",
            "attest",
            "--tier",
            "compatible",
            "--bundle",
            str(bundle),
            "--issued-at",
            "2026-01-01T00:00:00Z",
            "--out",
            str(out_path),
        ]
        code, out = _run(argv, capsys)
        # The attestation lists every requirement as missing, so its own
        # structural validation fails.
        assert code == 2
        assert "Requirements met: 0" in out
        assert "missing requirements" in out
        attestation = json.loads(out_path.read_text())
        assert attestation["requirements_met"] == []
        assert attestation["requirements_missing"] == STP_TIER_REQUIREMENTS["compatible"]

    def test_protocol_version_mismatch_fails(self, tmp_path):
        bundle = _stp_bundle(tmp_path)
        meta = json.loads((bundle / "meta.json").read_text())
        meta["protocol_version"] = "0.0.1"
        (bundle / "meta.json").write_text(json.dumps(meta))
        assert check_stp_certification_bundle(bundle, "compatible").verdict == "FAILED"


# ---------------------------------------------------------------------------
# emit-receipt: revocation check errors
# ---------------------------------------------------------------------------


def _revocation_list(path: Path, fingerprint: str, status: str) -> Path:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-01-01T00:00:00Z",
                "authority": "example",
                "keys": [
                    {
                        "derived_key_id": "spk-" + fingerprint[:16],
                        "fingerprint_sha256": fingerprint,
                        "status": status,
                        "status_reason": "example",
                    }
                ],
            }
        )
    )
    return path


def _signed_artifact(tmp_path: Path, key) -> tuple[Path, Path]:
    artifact = tmp_path / "artifact.json"
    artifact.write_text(json.dumps({"spec_id": "example", "value": 1}))
    digest = compute_manifest_hash({"spec_id": "example", "value": 1})
    signature = tmp_path / "artifact.sig"
    signature.write_text(base64.b64encode(key.sign(digest.encode())).decode())
    return artifact, signature


class TestEmitReceiptRevocation:
    def test_revocation_check_error_is_not_verified(
        self, tmp_path, capsys, monkeypatch, ed25519_key
    ):
        import specora_verify.revocation as revocation

        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        rev = _revocation_list(tmp_path / "rev.json", fingerprint, "active")

        def broken(*args, **kwargs):
            raise RuntimeError("simulated failure")

        monkeypatch.setattr(revocation, "check_key_trust", broken)
        out_path = tmp_path / "receipt.json"
        code, out = _run(
            [
                "--revocation-list",
                str(rev),
                "emit-receipt",
                "--artifact",
                str(artifact),
                "--signature",
                str(signature),
                "--public-key",
                str(pem_path),
                "--out",
                str(out_path),
            ],
            capsys,
        )
        assert code == 3
        assert "NOT_VERIFIED" in out
        assert "REVOCATION_CHECK_ERROR" in out
        assert not out_path.exists()

    def test_manifest_receipt_honours_revocation_list(self, tmp_path, capsys, ed25519_key):
        from specora_verify.canonical import canonical_json_bytes

        key, pem_path, fingerprint = ed25519_key
        body = {"spec_id": "example-manifest", "files": ["a"]}
        digest = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
        manifest = tmp_path / "m.json"
        manifest.write_text(
            json.dumps(
                dict(
                    body,
                    signing={
                        "manifest_sha256": digest,
                        "signature_b64": base64.b64encode(key.sign(digest.encode())).decode(),
                    },
                )
            )
        )
        argv = ["emit-receipt", "--manifest", str(manifest), "--public-key", str(pem_path)]

        code, out = _run(argv, capsys)
        assert code == 1  # no revocation list: key trust unknown, as in verify
        assert json.loads(out)["verification"]["result"] == "WARN"

        rev = _revocation_list(tmp_path / "rev.json", fingerprint, "revoked")
        code, out = _run(["--revocation-list", str(rev), *argv], capsys)
        assert code == 2
        receipt = json.loads(out)
        assert receipt["verification"]["result"] == "FAIL"
        assert receipt["verification"]["trust"]["key_status"] == "revoked"


# ---------------------------------------------------------------------------
# caller-supplied keys
# ---------------------------------------------------------------------------


class TestKeySource:
    def test_stdlib_key_parsing(self, ed25519_key):
        _, pem_path, fingerprint = ed25519_key
        raw = raw_ed25519_public_key(pem_path.read_bytes())
        assert raw is not None
        assert hashlib.sha256(raw).hexdigest() == fingerprint
        assert raw_ed25519_public_key(raw.hex()) == raw
        assert raw_ed25519_public_key(base64.b64encode(raw).decode()) == raw
        assert raw_ed25519_public_key("not a key") is None

    def test_fingerprint_normalization(self):
        fp = "AB" * 32
        assert normalize_fingerprint(fp) == "ab" * 32
        assert normalize_fingerprint("sha256:" + ":".join(["ab"] * 32)) == "ab" * 32
        with pytest.raises(ValueError):
            normalize_fingerprint("spk-abcd")

    def test_verify_states_key_source(self, tmp_path, capsys, ed25519_key):
        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        argv = [
            "verify",
            "--artifact",
            str(artifact),
            "--signature",
            str(signature),
            "--public-key",
            str(pem_path),
        ]
        code, out = _run(argv, capsys)
        assert code == 1  # no revocation list: unchanged WARN
        assert "supplied by the caller (--public-key)" in out
        assert "NOT checked against a pinned trust anchor" in out
        assert fingerprint in out

        code, out = _run(["--format", "json", *argv], capsys)
        source = json.loads(out)["key_source"]
        assert source["key_source"] == "caller_supplied"
        assert source["key_fingerprint_sha256"] == fingerprint
        assert source["pinned_trust_anchor_checked"] is False

    def test_expect_fingerprint_match_and_mismatch(self, tmp_path, capsys, ed25519_key):
        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        argv = [
            "verify",
            "--artifact",
            str(artifact),
            "--signature",
            str(signature),
            "--public-key",
            str(pem_path),
        ]
        code, out = _run([*argv, "--expect-fingerprint", fingerprint.upper()], capsys)
        assert code == 1
        assert "matches the fingerprint given with --expect-fingerprint" in out

        code, out = _run([*argv, "--expect-fingerprint", "0" * 64], capsys)
        assert code == 2
        assert "KEY_FINGERPRINT_MISMATCH" in out

        code, out = _run([*argv, "--expect-fingerprint", "xyz"], capsys)
        assert code == 3

    def test_expect_fingerprint_needs_a_key(self, tmp_path, capsys):
        log = tmp_path / "log.json"
        log.write_text("[]")
        code, out = _run(
            ["verify-log", "--log", str(log), "--expect-fingerprint", "0" * 64], capsys
        )
        assert code == 3
        assert "--expect-fingerprint needs --public-key" in out

    def test_emit_receipt_records_key_source(self, tmp_path, capsys, ed25519_key):
        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        code, out = _run(
            [
                "emit-receipt",
                "--artifact",
                str(artifact),
                "--signature",
                str(signature),
                "--public-key",
                str(pem_path),
                "--expect-fingerprint",
                fingerprint,
            ],
            capsys,
        )
        assert code == 1  # no revocation list: key trust unknown, as in verify
        public_key = json.loads(out)["verification"]["public_key"]
        assert public_key["key_source"]["key_source"] == "caller_supplied"
        assert public_key["key_source"]["expected_fingerprint_match"] is True

    def test_agent_identity_states_key_source(self, tmp_path, capsys):
        pytest.importorskip("cryptography")
        issuer_hex = json.loads((VECTORS / "agent-identity" / "ISSUER.json").read_text())[
            "issuer_public_key_hex"
        ]
        cert = tmp_path / "cert.json"
        cert.write_text(json.dumps(_vector("agent-identity/valid.json")["certificate"]))
        argv = ["agent-identity", "verify", str(cert), "--issuer-key-hex", issuer_hex]

        code, out = _run(["--format", "json", *argv], capsys)
        data = json.loads(out.splitlines()[0])
        source = data["key_source"]
        assert source["supplied_via"] == "--issuer-key-hex"
        assert source["pinned_trust_anchor_checked"] is False
        assert (
            source["key_fingerprint_sha256"]
            == hashlib.sha256(bytes.fromhex(issuer_hex)).hexdigest()
        )

        code, out = _run([*argv, "--expect-fingerprint", "0" * 64], capsys)
        assert code == 2
        assert "KEY_FINGERPRINT_MISMATCH" in out


# ---------------------------------------------------------------------------
# Revocation lists that name one key more than once
# ---------------------------------------------------------------------------


def _conflicting_list(path: Path, fingerprint: str, statuses: list[str]) -> Path:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-01-01T00:00:00Z",
                "authority": "example",
                "keys": [
                    {
                        "derived_key_id": "spk-" + fingerprint[:16],
                        "fingerprint_sha256": fingerprint,
                        "status": status,
                        "status_reason": "example",
                    }
                    for status in statuses
                ],
            }
        )
    )
    return path


class TestConflictingRevocationEntries:
    @pytest.mark.parametrize(
        "statuses", [["active", "revoked"], ["revoked", "active"], ["retired", "revoked"]]
    )
    def test_revoked_entry_wins_in_any_order(self, statuses):
        from specora_verify.revocation import parse_revocation_list

        fp = "ab" * 32
        data = json.loads(_conflicting_list_text(fp, statuses))
        rl = parse_revocation_list(data)
        assert rl.get_status(fingerprint=fp) == "revoked"
        assert rl.conflicts, "a key listed with different statuses must be reported"

    def test_retired_wins_over_active(self):
        from specora_verify.revocation import parse_revocation_list

        fp = "cd" * 32
        rl = parse_revocation_list(json.loads(_conflicting_list_text(fp, ["active", "retired"])))
        assert rl.get_status(fingerprint=fp) == "retired"

    def test_same_status_twice_is_not_a_conflict(self):
        from specora_verify.revocation import parse_revocation_list

        fp = "ef" * 32
        rl = parse_revocation_list(json.loads(_conflicting_list_text(fp, ["active", "active"])))
        assert rl.conflicts == []

    @pytest.mark.parametrize("statuses", [["active", "revoked"], ["revoked", "active"]])
    def test_verify_fails_in_any_order(self, tmp_path, capsys, ed25519_key, statuses):
        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        rev = _conflicting_list(tmp_path / "rev.json", fingerprint, statuses)
        code, out = _run(
            [
                "--revocation-list",
                str(rev),
                "verify",
                "--artifact",
                str(artifact),
                "--signature",
                str(signature),
                "--public-key",
                str(pem_path),
            ],
            capsys,
        )
        assert code == 2, out
        assert "more than once" in out

    @pytest.mark.parametrize("statuses", [["active", "revoked"], ["revoked", "active"]])
    def test_emit_receipt_fails_in_any_order(self, tmp_path, capsys, ed25519_key, statuses):
        key, pem_path, fingerprint = ed25519_key
        artifact, signature = _signed_artifact(tmp_path, key)
        rev = _conflicting_list(tmp_path / "rev.json", fingerprint, statuses)
        out_path = tmp_path / "receipt.json"
        code, out = _run(
            [
                "--revocation-list",
                str(rev),
                "emit-receipt",
                "--artifact",
                str(artifact),
                "--signature",
                str(signature),
                "--public-key",
                str(pem_path),
                "--out",
                str(out_path),
            ],
            capsys,
        )
        assert code == 2, out


def _conflicting_list_text(fingerprint: str, statuses: list[str]) -> str:
    return json.dumps(
        {
            "version": 1,
            "generated_at": "2026-01-01T00:00:00Z",
            "authority": "example",
            "keys": [
                {
                    "derived_key_id": "spk-" + fingerprint[:16],
                    "fingerprint_sha256": fingerprint,
                    "status": s,
                }
                for s in statuses
            ],
        }
    )


class TestPublishedSchemaParity:
    """The contract validator accepts exactly what the published schemas accept."""

    SCHEMAS = {
        "proof-manifest": "manifest/proof-manifest-1.0.0.json",
        "attestation-manifest": "manifest/attestation-manifest-1.0.0.json",
        "anchor-payload": "anchor/anchor-payload-1.0.0.json",
        "anchor-receipt": "anchor-receipts/anchor-receipt-1.0.0.json",
    }

    @staticmethod
    def _schema(spec_id):
        import json as _json
        from pathlib import Path as _Path

        root = _Path(__file__).resolve().parent.parent
        return _json.loads((root / "docs" / "schemas" / f"{spec_id}-v1.0.json").read_text())

    @pytest.mark.parametrize("spec_id", sorted(SCHEMAS))
    def test_enums_required_and_extra_fields_match(self, spec_id):
        from specora_verify.contracts.registry import get_contract

        schema = self._schema(spec_id)
        contract = get_contract(spec_id, "1.0.0")
        assert set(contract.required_fields) == set(schema["required"])
        assert schema["additionalProperties"] is False
        assert set(contract.get_field_validators()) == set(schema["properties"])
        for name, rule in schema["properties"].items():
            expected_type = contract.get_field_validators()[name][0]
            if "enum" in rule:
                assert expected_type == "enum:" + "|".join(rule["enum"]), name

    @pytest.mark.parametrize("spec_id", sorted(SCHEMAS))
    def test_a_field_the_schema_does_not_allow_is_refused(self, spec_id):
        doc = _vector(self.SCHEMAS[spec_id])
        assert validate_manifest(doc, spec_id=spec_id).valid
        doc["note"] = "added"
        result = validate_manifest(doc, spec_id=spec_id)
        assert not result.valid
        assert any("does not allow: note" in e for e in result.errors)

    @pytest.mark.parametrize(
        ("spec_id", "field", "value"),
        [
            ("proof-manifest", "root_type", "monthly"),
            ("proof-manifest", "root_type", "window"),
            ("attestation-manifest", "snapshot_type", "calibration"),
            ("attestation-manifest", "snapshot_type", "drift"),
            ("anchor-payload", "root_type", "hourly"),
        ],
    )
    def test_values_outside_the_schema_enums_are_refused(self, spec_id, field, value):
        doc = _vector(self.SCHEMAS[spec_id])
        doc[field] = value
        assert not validate_manifest(doc, spec_id=spec_id).valid


class TestPassElevenInputRules:
    """Unusable inputs are ERROR (exit 3), never a failed verification."""

    # os.devnull is /dev/null on POSIX and nul on Windows.
    @pytest.mark.parametrize("path", [".", os.devnull], ids=["folder", "devnull"])
    def test_bundle_verify_of_a_folder_or_device_is_an_error(self, path, capsys):
        code, out = _run(["--format", "json", "bundle", "verify", path], capsys)
        doc = json.loads(out)
        assert (code, doc["verdict"]) == (3, "ERROR")
        message = doc["error"]["message"]
        if sys.platform == "win32" and path == os.devnull:
            # Whether nul can be stat'ed varies; either way nothing is checked.
            assert "not a regular file" in message or "File not found" in message, message
        else:
            assert "not a regular file" in message

    def test_an_empty_path_argument_is_a_usage_error(self, tmp_path, capsys, monkeypatch):
        monkeypatch.chdir(tmp_path)
        code, out = _run(["--format", "json", "verify-external-anchor-chain", ""], capsys)
        doc = json.JSONDecoder().raw_decode(out)[0]
        assert (code, doc["verdict"], doc["error"]["code"]) == (3, "ERROR", "USAGE_ERROR")
        assert "needs a path, got an empty value" in doc["error"]["message"]

    def test_an_oversized_key_file_is_refused_without_reading_it_all(
        self, tmp_path, capsys, monkeypatch
    ):
        pytest.importorskip("cryptography")
        from specora_verify import cli

        monkeypatch.setattr(cli, "MAX_KEY_OR_REGISTRY_BYTES", 1024)
        artifact = tmp_path / "a.json"
        artifact.write_text('{"records": [{"id": "r1"}]}')
        (tmp_path / "a.sig").write_text("AAAA")
        key = tmp_path / "key.pem"
        key.write_bytes(b"x" * 4096)
        code, out = _run(["--format", "json", "verify", "--artifact", str(artifact),
                          "--signature", str(tmp_path / "a.sig"), "--public-key", str(key)],
                         capsys)  # fmt: skip
        doc = json.loads(out)
        assert (code, doc["verdict"]) == (3, "ERROR")
        assert "larger than" in doc["error"]["message"]

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ('{"a": 1e-999999}', "does not round-trip"),
            ('{"a": 1.2345678901234567e-320}', "does not round-trip"),
            ('{"c": 0.10000000000000000555}', "more significant digits"),
        ],
    )
    def test_a_number_that_does_not_round_trip_is_refused(self, text, why):
        from specora_verify.jsonload import InputShapeError, loads_strict

        with pytest.raises(InputShapeError, match=why):
            loads_strict(text)

    def test_exact_numbers_still_load(self):
        from specora_verify.jsonload import loads_strict

        assert loads_strict('{"a": 0.1, "b": 1.50, "c": 2e3, "d": 1e-300, "e": -0.0}') == {
            "a": 0.1, "b": 1.5, "c": 2000.0, "d": 1e-300, "e": -0.0}  # fmt: skip

    @pytest.mark.parametrize(
        ("literal", "value"),
        [("0.10000000000000001", 0.1), ("4.9E-324", 5e-324), ("1.5000000000000000000000", 1.5)],
    )
    def test_faithful_longer_spellings_are_accepted(self, literal, value):
        """C's %.17g and Java's shortest subnormal, and padded zeros."""
        from specora_verify.jsonload import loads_strict

        assert loads_strict(f'{{"a": {literal}}}') == {"a": value}

    def test_every_double_round_trips_in_its_usual_spellings(self):
        import math
        import struct

        from specora_verify.jsonload import loads_strict

        rnd = __import__("random").Random(1)
        for _ in range(20_000):
            value = struct.unpack("<d", rnd.getrandbits(64).to_bytes(8, "little"))[0]
            if math.isnan(value) or math.isinf(value):
                continue
            for literal in (repr(value), f"{value:.17g}", repr(value).upper()):
                if "e" not in literal.lower() and "." not in literal:
                    literal += ".0"
                assert loads_strict(f'{{"a": {literal}}}')["a"] == value, literal

    def test_a_revoked_key_without_a_reason_says_so(self, tmp_path):
        from specora_verify.fingerprint import derive_key_id
        from specora_verify.revocation import check_key_trust, load_revocation_list
        from tests.test_json_sweep import World

        world = World(tmp_path)
        listing = load_revocation_list(world.revocation_list("revoked"))
        result = check_key_trust(
            revocation_list=listing,
            key_id=derive_key_id(world.fingerprint),
            fingerprint=world.fingerprint,
        )
        assert result.error is not None
        assert "None" not in result.error
        assert "gives no reason" in result.error


class TestCertifyAttestTiers:
    """certify attest writes enterprise attestations only."""

    @pytest.mark.parametrize("tier", ["basic", "regulated"])
    def test_the_command_refuses_other_tiers(self, tier, tmp_path, capsys):
        out_path = tmp_path / "att.json"
        argv = ["certify", "attest", "--tier", tier, "--bundle", str(tmp_path),
                "--issued-at", "2026-01-01T00:00:00Z", "--out", str(out_path)]  # fmt: skip
        code, out = _run(argv, capsys)
        assert code == 3
        assert "invalid choice" in out
        assert not out_path.exists()

    @pytest.mark.parametrize("tier", ["basic", "regulated"])
    def test_the_library_refuses_other_tiers(self, tier, tmp_path):
        from specora_verify.validators.certification import generate_attestation

        with pytest.raises(ValueError, match="enterprise"):
            generate_attestation(tmp_path, tier, "2026-01-01T00:00:00Z", "x", "1.0.0")


def test_a_registry_over_4_mib_is_refused_before_it_is_parsed(tmp_path, capsys):
    from specora_verify.cli import MAX_KEY_OR_REGISTRY_BYTES

    assert MAX_KEY_OR_REGISTRY_BYTES == 4 << 20
    statements = tmp_path / "st"
    statements.mkdir()
    registry = tmp_path / "reg.json"
    registry.write_text("[" + ",".join(["{}"] * ((4 << 20) // 3 + 10)) + "]")
    code, out = _run(["--format", "json", "witness", "verify-network", "--statements-dir",
                      str(statements), "--registry", str(registry)], capsys)  # fmt: skip
    doc = json.loads(out)
    assert code == 3
    assert "larger than 4 MiB" in json.dumps(doc)


@pytest.mark.parametrize("field", ["id", "org_id", "root_hash", "created_at"])
def test_a_trailing_newline_does_not_pass_a_pattern(field):
    manifest = _vector("manifest/proof-manifest-1.0.0.json")
    assert validate_manifest(manifest).valid
    manifest[field] = manifest[field] + "\n"
    assert not validate_manifest(manifest).valid


ARABIC_INDIC = "٢٠٢٦-٠١-٠١T٠٠:٠٠:٠٠Z"


@pytest.mark.parametrize(
    "pattern_owner",
    [
        "specora_verify.revocation",
        "specora_verify.contracts.registry",
        "specora_verify.validators.registry",
        "specora_verify.validators.witness",
    ],
)
def test_timestamp_patterns_take_ascii_digits_only(pattern_owner):
    import importlib

    pattern = importlib.import_module(pattern_owner).TIMESTAMP_PATTERN
    assert pattern.fullmatch("2026-01-01T00:00:00Z")
    assert not pattern.fullmatch(ARABIC_INDIC)


@pytest.mark.parametrize(
    "issued_at",
    [ARABIC_INDIC, "2026-01-01T00:00:00Z\n", "2026-01-01T00:00:00+00:00", "2026-01-01 00:00:00Z"],
)
def test_certification_issued_at_takes_ascii_digits_and_z_only(issued_at):
    """The attestation's own timestamp pattern, which lives inside the validator."""
    from specora_verify.validators.certification import validate_attestation

    vector = VECTORS / "certification" / "certification-attestation-1.0.0.json"
    payload = json.loads(vector.read_text(encoding="utf-8"))
    assert validate_attestation(payload).valid
    payload["issued_at"] = issued_at
    result = validate_attestation(payload)
    assert not result.valid
    assert "issued_at must be an RFC 3339 UTC timestamp ending in Z" in result.errors


def test_a_revocation_list_with_non_ascii_digits_is_refused():
    from specora_verify.revocation import parse_revocation_list
    from specora_verify.signature import VerificationError

    with pytest.raises(VerificationError, match="generated_at"):
        parse_revocation_list(
            {"version": 1, "generated_at": ARABIC_INDIC, "authority": "example", "keys": []}
        )
