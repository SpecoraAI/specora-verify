"""Commands that are given nothing to verify, or that skip a check, must not pass.

Covers:
- mirror verify-latest and mirror verify-anchors use --public-key;
- stp verify rejects an empty or untyped message and a seal check with no
  expected seal;
- certify verify reports what it did not check and compares evidence hashes
  with a bundle when one is given;
- every command that reads JSON rejects an object that repeats a key;
- scaffold output matches the published JSON schemas.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from specora_verify.canonical import canonical_json_bytes
from specora_verify.cli import main

REPO = Path(__file__).resolve().parents[1]
DUPLICATE = '{"a": 1, "a": 2}'


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    code = excinfo.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    return key, pem_path


# ---------------------------------------------------------------------------
# External anchors for the mirror commands
# ---------------------------------------------------------------------------

GENESIS = "0" * 64


def _anchor(index: int, previous: str, key, *, timestamp: str = "2026-03-01T00:00:00Z") -> dict:
    body = {
        "schema_version": 1,
        "timestamp": timestamp,
        "chain_head_index": index,
        "chain_head_hash": _sha(f"head-{index}".encode()),
        "chain_head_signature": "c2lnbmF0dXJl",
        "chain_head_key_id": "test-key",
        "previous_external_anchor_hash": previous,
    }
    anchor_hash = _sha(canonical_json_bytes(body))
    signature = base64.b64encode(key.sign(anchor_hash.encode("utf-8"))).decode()
    return {
        **body,
        "anchor_hash": anchor_hash,
        "anchor_signature": signature,
        "anchor_key_id": "test-key",
    }


def _pin(key) -> list[str]:
    """--expect-fingerprint for a private key's public half (pins the key)."""
    from cryptography.hazmat.primitives import serialization

    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return ["--expect-fingerprint", _sha(raw)]


def _write(path: Path, data: dict | str) -> Path:
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def _latest(tmp_path: Path, anchor: dict) -> list[str]:
    gh = _write(tmp_path / "gh.json", anchor)
    s3 = _write(tmp_path / "s3.json", anchor)
    return [
        "mirror",
        "verify-latest",
        "--offline",
        "--local-github",
        str(gh),
        "--local-s3",
        str(s3),
    ]


class TestMirrorVerifyLatestKey:
    def test_signed_anchor_with_key_is_verified(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        code, out = _run(["--format", "json", *argv, "--public-key", str(pem), *_pin(key)], capsys)
        assert code == 0, out
        data, _ = json.JSONDecoder().raw_decode(out)
        assert data["verdict"] == "VERIFIED"
        assert data["signatures_checked"] == 2

    def test_wrong_key_fails(self, tmp_path, capsys, ed25519_key):
        ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
        _, pem = ed25519_key
        other = ed.Ed25519PrivateKey.generate()
        argv = _latest(tmp_path, _anchor(1, GENESIS, other))
        code, out = _run([*argv, "--public-key", str(pem)], capsys)
        assert code == 2, out
        assert "signature" in out.lower()

    def test_tampered_body_fails_with_key(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        anchor = _anchor(1, GENESIS, key)
        anchor["chain_head_hash"] = _sha(b"something else")
        argv = _latest(tmp_path, anchor)
        code, out = _run([*argv, "--public-key", str(pem)], capsys)
        assert code == 2, out

    def test_without_key_is_limited(self, tmp_path, capsys, ed25519_key):
        key, _ = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        code, out = _run(argv, capsys)
        assert code == 1, out
        assert "signatures were NOT checked" in out

    def test_explicit_skip_exits_zero_but_is_labelled(self, tmp_path, capsys, ed25519_key):
        key, _ = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        code, out = _run([*argv, "--skip-signatures"], capsys)
        assert code == 0, out
        assert "VERIFIED_LIMITED" in out

    def test_key_with_skip_is_a_usage_error(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        code, out = _run([*argv, "--public-key", str(pem), "--skip-signatures"], capsys)
        assert code == 3, out

    def test_key_with_no_signed_source_is_not_verified(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        anchor = _anchor(7, GENESIS, key)
        dns = _write(tmp_path / "dns.txt", f"v=sa1;i=7;h={anchor['anchor_hash'][:32]};t=1")
        code, out = _run(
            [
                "mirror",
                "verify-latest",
                "--offline",
                "--local-dns",
                str(dns),
                "--quorum",
                "1",
                "--public-key",
                str(pem),
            ],
            capsys,
        )
        assert code == 3, out
        assert "NOT_VERIFIED" in out

    def test_receipt_records_key_fingerprint(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        receipt = tmp_path / "receipt.json"
        code, out = _run(
            [*argv, "--public-key", str(pem), *_pin(key), "--emit-receipt", str(receipt)], capsys
        )
        assert code == 0, out
        assert len(json.loads(receipt.read_text())["public_key_fingerprint"]) == 64

    def test_expect_fingerprint_mismatch_fails(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _latest(tmp_path, _anchor(1, GENESIS, key))
        code, out = _run(
            [*argv, "--public-key", str(pem), "--expect-fingerprint", "ab" * 32], capsys
        )
        assert code == 2, out


def _anchor_dirs(tmp_path: Path, anchors: list[dict]) -> list[str]:
    gh = tmp_path / "gh"
    s3 = tmp_path / "s3"
    gh.mkdir()
    s3.mkdir()
    for i, anchor in enumerate(anchors):
        _write(gh / f"anchor-{i:04d}.json", anchor)
        _write(s3 / f"anchor-{i:04d}.json", anchor)
    return [
        "mirror",
        "verify-anchors",
        "--since",
        "2026-01-01",
        "--offline",
        "--local-github-dir",
        str(gh),
        "--local-s3-dir",
        str(s3),
    ]


def _chain_of(key, n: int) -> list[dict]:
    anchors, previous = [], GENESIS
    for i in range(n):
        anchor = _anchor(i + 1, previous, key)
        anchors.append(anchor)
        previous = anchor["anchor_hash"]
    return anchors


class TestMirrorVerifyAnchorsKey:
    def test_signed_chain_with_key_is_verified(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _anchor_dirs(tmp_path, _chain_of(key, 3))
        code, out = _run([*argv, "--public-key", str(pem), *_pin(key)], capsys)
        assert code == 0, out
        assert "VERIFIED" in out

    def test_bad_signature_in_chain_fails(self, tmp_path, capsys, ed25519_key):
        ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
        key, pem = ed25519_key
        anchors = _chain_of(key, 3)
        anchors[1]["anchor_signature"] = base64.b64encode(
            ed.Ed25519PrivateKey.generate().sign(anchors[1]["anchor_hash"].encode())
        ).decode()
        argv = _anchor_dirs(tmp_path, anchors)
        code, out = _run([*argv, "--public-key", str(pem)], capsys)
        assert code == 2, out

    def test_without_key_is_limited(self, tmp_path, capsys, ed25519_key):
        key, _ = ed25519_key
        argv = _anchor_dirs(tmp_path, _chain_of(key, 2))
        code, out = _run(argv, capsys)
        assert code == 1, out
        assert "signatures were NOT checked" in out

    def test_unreadable_anchor_file_is_not_skipped(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        argv = _anchor_dirs(tmp_path, _chain_of(key, 2))
        (tmp_path / "gh" / "anchor-0009.json").write_text("{not json", encoding="utf-8")
        code, out = _run([*argv, "--public-key", str(pem)], capsys)
        assert code == 2, out
        assert "anchor-0009.json" in out


# ---------------------------------------------------------------------------
# stp verify
# ---------------------------------------------------------------------------


class TestStpVerify:
    def test_empty_object_fails(self, tmp_path, capsys):
        code, out = _run(["stp", "verify", str(_write(tmp_path / "m.json", "{}"))], capsys)
        assert code == 2, out
        assert "message_type" in out

    def test_unknown_shape_fails(self, tmp_path, capsys):
        path = _write(tmp_path / "m.json", {"hello": "world"})
        code, out = _run(["stp", "verify", str(path)], capsys)
        assert code == 2, out

    def test_array_fails_without_crashing(self, tmp_path, capsys):
        code, out = _run(["stp", "verify", str(_write(tmp_path / "m.json", "[]"))], capsys)
        assert code == 2, out
        assert "Internal error" not in out

    def test_check_seal_without_expected_seal_is_usage_error(self, tmp_path, capsys):
        vector = _stp_sample(tmp_path, "agent-identity-request.json")
        code, out = _run(["stp", "verify", str(vector), "--check-seal"], capsys)
        assert code == 3, out
        assert "--expected-seal" in out

    def test_payload_of_wrong_type_fails(self, tmp_path, capsys):
        path = _write(
            tmp_path / "m.json",
            {
                "message_type": "agent.identity",
                "protocol_version": "1.0.0",
                "payload": "not an object",
            },
        )
        code, out = _run(["stp", "verify", str(path)], capsys)
        assert code == 2, out
        assert "Internal error" not in out


# ---------------------------------------------------------------------------
# certify verify
# ---------------------------------------------------------------------------


def _enterprise_bundle_and_attestation(tmp_path: Path) -> tuple[Path, dict]:
    from specora_verify.scaffold import generate_scaffold
    from specora_verify.validators.certification import generate_attestation

    bundle = tmp_path / "bundle"
    assert generate_scaffold(
        output_dir=bundle, tier="enterprise", name="acme", version="1.0.0"
    ).success
    attestation = generate_attestation(
        bundle,
        "enterprise",
        "2026-03-01T00:00:00Z",
        "acme",
        "1.0.0",
        vendor_id="12345678-1234-4234-8234-123456789abc",
        node_verifier_commit="abc1234",
    )
    attestation["requirements_met"] = attestation["requirements_missing"]
    attestation["requirements_missing"] = []
    return bundle, attestation


def _sign_attestation(tmp_path: Path, key, attestation: dict) -> Path:
    digest = _sha(canonical_json_bytes(attestation))
    sig = tmp_path / "att.sig"
    sig.write_text(base64.b64encode(key.sign(digest.encode("utf-8"))).decode("ascii"))
    return sig


class TestCertifyVerify:
    def test_structure_only_is_limited(self, tmp_path, capsys):
        _, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(["certify", "verify", str(path)], capsys)
        assert code == 1, out
        assert "VERIFIED_LIMITED" in out
        assert "evidence" in out.lower()

    def test_matching_bundle_unsigned_is_limited(self, tmp_path, capsys):
        # The attestation's requirement lists were edited by hand. Matching
        # evidence hashes do not show who issued the attestation, so the
        # verdict must say the signature was not checked and must not exit 0.
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(["certify", "verify", str(path), "--bundle", str(bundle)], capsys)
        assert code == 1, out
        assert "VERIFIED_LIMITED" in out
        assert "signatures were NOT checked" in out

    def test_matching_bundle_unsigned_ci_fails(self, tmp_path, capsys):
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(["--ci", "certify", "verify", str(path), "--bundle", str(bundle)], capsys)
        assert code == 2, out

    def test_signed_with_matching_bundle_is_verified(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        sig = _sign_attestation(tmp_path, key, attestation)
        code, out = _run(
            [
                "certify",
                "verify",
                str(path),
                "--bundle",
                str(bundle),
                "--signature",
                str(sig),
                "--public-key",
                str(pem),
                *_pin(key),
            ],
            capsys,
        )
        assert code == 0, out
        assert out.rstrip().splitlines()[-1] == "Verdict: VERIFIED"

    def test_signed_without_bundle_is_limited(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        _, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        sig = _sign_attestation(tmp_path, key, attestation)
        code, out = _run(
            ["certify", "verify", str(path), "--signature", str(sig), "--public-key", str(pem)],
            capsys,
        )
        assert code == 1, out
        assert "evidence NOT checked" in out

    def test_edited_after_signing_fails(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        sig = _sign_attestation(tmp_path, key, attestation)
        attestation["notes"] = "changed after signing"
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(
            [
                "certify",
                "verify",
                str(path),
                "--bundle",
                str(bundle),
                "--signature",
                str(sig),
                "--public-key",
                str(pem),
            ],
            capsys,
        )
        assert code == 2, out

    def test_wrong_key_fails(self, tmp_path, capsys, ed25519_key):
        ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
        _, pem = ed25519_key
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        sig = _sign_attestation(tmp_path, ed.Ed25519PrivateKey.generate(), attestation)
        code, out = _run(
            [
                "certify",
                "verify",
                str(path),
                "--bundle",
                str(bundle),
                "--signature",
                str(sig),
                "--public-key",
                str(pem),
            ],
            capsys,
        )
        assert code == 2, out

    @pytest.mark.parametrize("option", ["--signature", "--public-key"])
    def test_half_of_signature_pair_is_usage_error(self, tmp_path, capsys, option):
        _, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        other = _write(tmp_path / "x.txt", "x")
        code, out = _run(["certify", "verify", str(path), option, str(other)], capsys)
        assert code == 3, out

    def test_changed_bundle_file_fails(self, tmp_path, capsys):
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        meta = bundle / "meta.json"
        data = json.loads(meta.read_text())
        data["created_at"] = "2020-01-01T00:00:00Z"
        meta.write_text(json.dumps(data))
        code, out = _run(["certify", "verify", str(path), "--bundle", str(bundle)], capsys)
        assert code == 2, out
        assert "meta" in out

    def test_missing_bundle_file_fails(self, tmp_path, capsys):
        bundle, attestation = _enterprise_bundle_and_attestation(tmp_path)
        path = _write(tmp_path / "att.json", attestation)
        (bundle / "proofs" / "anchor-receipt.json").unlink()
        code, out = _run(["certify", "verify", str(path), "--bundle", str(bundle)], capsys)
        assert code == 2, out

    def test_evidence_hash_of_wrong_form_fails(self, tmp_path, capsys):
        _, attestation = _enterprise_bundle_and_attestation(tmp_path)
        attestation["evidence_hashes"]["meta"] = "not-a-hash"
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(["certify", "verify", str(path)], capsys)
        assert code == 2, out

    def test_tier_outside_wire_spec_fails(self, tmp_path, capsys):
        _, attestation = _enterprise_bundle_and_attestation(tmp_path)
        attestation["tier"] = "basic"
        path = _write(tmp_path / "att.json", attestation)
        code, out = _run(["certify", "verify", str(path)], capsys)
        assert code == 2, out

    def test_empty_object_fails(self, tmp_path, capsys):
        code, out = _run(["certify", "verify", str(_write(tmp_path / "a.json", "{}"))], capsys)
        assert code == 2, out


# ---------------------------------------------------------------------------
# Repeated JSON keys, in every command that reads JSON
# ---------------------------------------------------------------------------


def _dup(tmp_path: Path, name: str = "dup.json") -> str:
    return str(_write(tmp_path / name, DUPLICATE))


def _dup_dir(tmp_path: Path) -> str:
    d = tmp_path / "dir"
    d.mkdir()
    _write(d / "a.json", DUPLICATE)
    return str(d)


SINGLE_FILE_COMMANDS = [
    ["canonicalize"],
    ["manifest", "hash"],
    ["anchor", "hash"],
    ["anchor", "verify"],
    ["receipt", "hash"],
    ["receipt", "verify"],
    ["certify", "hash"],
    ["certify", "verify"],
    ["stp", "verify"],
    ["stp", "hash"],
    ["stp", "inspect"],
    ["stp", "simulate"],
    ["stp", "certify", "verify"],
    ["verify-external-anchor"],
    ["witness", "verify"],
    ["registry", "verify"],
]


@pytest.mark.parametrize("command", SINGLE_FILE_COMMANDS, ids=" ".join)
def test_repeated_key_rejected(command, tmp_path, capsys):
    code, out = _run([*command, _dup(tmp_path)], capsys)
    assert code != 0, out
    assert "repeats the key" in out, out


def test_repeated_key_rejected_agent_identity(tmp_path, capsys):
    code, out = _run(
        ["agent-identity", "verify", _dup(tmp_path), "--issuer-key-hex", "00" * 32], capsys
    )
    assert code != 0 and "repeats the key" in out, out


def test_repeated_key_rejected_verify_log(tmp_path, capsys):
    code, out = _run(["verify-log", "--log", _dup(tmp_path)], capsys)
    assert code != 0 and "repeats the key" in out, out


def test_repeated_key_rejected_verify_signature(tmp_path, capsys, ed25519_key):
    _, pem = ed25519_key
    sig = _write(tmp_path / "sig.txt", "c2ln")
    code, out = _run(
        ["verify", "--artifact", _dup(tmp_path), "--signature", str(sig), "--public-key", str(pem)],
        capsys,
    )
    assert code != 0 and "repeats the key" in out, out


def test_repeated_key_rejected_emit_receipt(tmp_path, capsys):
    code, out = _run(
        ["emit-receipt", "--artifact", _dup(tmp_path), "--out", str(tmp_path / "r.json")], capsys
    )
    assert code != 0 and "repeats the key" in out, out


@pytest.mark.parametrize(
    "command",
    [
        ["verify-external-anchor-chain"],
        ["registry", "verify-chain"],
    ],
    ids=" ".join,
)
def test_repeated_key_rejected_in_directory(command, tmp_path, capsys):
    code, out = _run([*command, _dup_dir(tmp_path)], capsys)
    assert code != 0, out
    assert "repeats the key" in out, out


def test_repeated_key_rejected_mirror_latest(tmp_path, capsys):
    code, out = _run(
        [
            "mirror",
            "verify-latest",
            "--offline",
            "--local-github",
            _dup(tmp_path, "a.json"),
            "--local-s3",
            _dup(tmp_path, "b.json"),
        ],
        capsys,
    )
    assert code != 0 and "repeats the key" in out, out


def _stp_sample(tmp_path: Path, name: str) -> Path:
    from specora_verify.validators.stp_certification import generate_stp_certification_scaffold

    out = tmp_path / "stp-scaffold"
    generate_stp_certification_scaffold(out, "compatible", "acme")
    return out / "samples" / name


def test_repeated_key_rejected_stp_simulate_policy(tmp_path, capsys):
    vector = _stp_sample(tmp_path, "execution-authorize-request.json")
    code, out = _run(["stp", "simulate", str(vector), "--policy", _dup(tmp_path)], capsys)
    assert code != 0 and "repeats the key" in out, out


def test_repeated_key_rejected_revocation_list(tmp_path, capsys):
    code, out = _run(
        ["--revocation-list", _dup(tmp_path), "canonicalize", _dup(tmp_path, "x.json")], capsys
    )
    assert code != 0 and "repeats the key" in out, out


def test_no_plain_json_loads_on_inputs():
    """Inputs are parsed with the strict loader. Our own serialisation is exempt."""
    offenders = []
    for path in sorted((REPO / "specora_verify").rglob("*.py")):
        if path.name == "jsonload.py":
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "json.load(" in line or "json.loads(" in line or ".json()" in line:
                offenders.append(f"{path.relative_to(REPO)}:{lineno}: {line.strip()}")
    assert offenders == []


# ---------------------------------------------------------------------------
# Scaffold output against the published schemas
# ---------------------------------------------------------------------------

SCHEMAS = REPO / "docs" / "schemas"
SCAFFOLD_SCHEMAS = {
    "proofs/proof-manifest.json": "proof-manifest-v1.0.json",
    "proofs/attestation-manifest.json": "attestation-manifest-v1.0.json",
    "proofs/anchor-payload.json": "anchor-payload-v1.0.json",
    "proofs/anchor-receipt.json": "anchor-receipt-v1.0.json",
}


@pytest.mark.parametrize("tier", ["basic", "enterprise", "regulated"])
def test_scaffold_matches_published_schemas(tier, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    from specora_verify.scaffold import generate_scaffold

    out = tmp_path / "bundle"
    assert generate_scaffold(output_dir=out, tier=tier, name="acme", version="1.0.0").success
    checked = 0
    for rel, schema_name in SCAFFOLD_SCHEMAS.items():
        target = out / rel
        if not target.exists():
            continue
        schema = json.loads((SCHEMAS / schema_name).read_text())
        validator = jsonschema.validators.validator_for(schema)(schema)
        errors = [e.message for e in validator.iter_errors(json.loads(target.read_text()))]
        assert errors == [], f"{rel}: {errors}"
        checked += 1
    assert checked == (2 if tier == "basic" else 4)


def test_scaffold_is_internally_consistent(tmp_path):
    """The hash links between scaffold files hold, so certify check reports real gaps."""
    from specora_verify.scaffold import generate_scaffold
    from specora_verify.validators.certification import check_certification_bundle

    out = tmp_path / "bundle"
    assert generate_scaffold(
        output_dir=out, tier="enterprise", name="acme", version="1.0.0"
    ).success
    result = check_certification_bundle(out, "enterprise")
    problems = [e for e in result.errors if not e.startswith("verification/")]
    assert problems == []
    # An unedited scaffold never passes: its verification output is a placeholder.
    assert not result.valid


# ---------------------------------------------------------------------------
# Key-trust options are used or refused
# ---------------------------------------------------------------------------


def _rev_list(tmp_path: Path) -> str:
    p = tmp_path / "rev.json"
    p.write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-01-01T00:00:00Z",
                "authority": "example",
                "keys": [],
            }
        )
    )
    return str(p)


@pytest.mark.parametrize("flags", [["--revocation-list", None], ["--require-trusted-key"]])
def test_trust_options_refused_by_commands_that_ignore_them(flags, tmp_path, capsys):
    argv = [_rev_list(tmp_path) if f is None else f for f in flags]
    target = _write(tmp_path / "x.json", {"a": 1})
    code, out = _run([*argv, "canonicalize", str(target)], capsys)
    assert code == 3, out
    assert "USAGE_ERROR" in out


def test_require_trusted_key_without_list_is_refused(tmp_path, capsys, ed25519_key):
    key, pem = ed25519_key
    artifact = _write(tmp_path / "a.json", {"spec_id": "x"})
    digest = _sha(canonical_json_bytes({"spec_id": "x"}))
    sig = tmp_path / "a.sig"
    sig.write_text(base64.b64encode(key.sign(digest.encode())).decode())
    for cmd in (
        ["verify", "--artifact", str(artifact), "--signature", str(sig), "--public-key", str(pem)],
        [
            "emit-receipt",
            "--artifact",
            str(artifact),
            "--signature",
            str(sig),
            "--public-key",
            str(pem),
        ],
    ):
        code, out = _run(["--require-trusted-key", *cmd], capsys)
        assert code == 3, (cmd, out)


# ---------------------------------------------------------------------------
# emit-receipt
# ---------------------------------------------------------------------------


def test_emit_receipt_signature_without_key_is_refused(tmp_path, capsys):
    artifact = _write(tmp_path / "a.json", {"spec_id": "x"})
    sig = tmp_path / "a.sig"
    sig.write_text("c2ln")
    code, out = _run(["emit-receipt", "--artifact", str(artifact), "--signature", str(sig)], capsys)
    assert code == 3, out


def test_emit_receipt_key_without_signature_is_refused(tmp_path, capsys, ed25519_key):
    _, pem = ed25519_key
    artifact = _write(tmp_path / "a.json", {"spec_id": "x"})
    code, out = _run(
        [
            "emit-receipt",
            "--artifact",
            str(artifact),
            "--public-key",
            str(pem),
            "--allow-hash-only",
        ],
        capsys,
    )
    assert code == 3, out


def test_emit_receipt_empty_evidence_bundle(tmp_path, capsys):
    artifact = _write(tmp_path / "a.json", {"metadata": {}, "records": []})
    code, out = _run(["emit-receipt", "--artifact", str(artifact), "--allow-hash-only"], capsys)
    assert code == 2, out
    assert "NO_EVIDENCE" in out


def test_emit_receipt_hash_only_names_the_limitation(tmp_path, capsys):
    artifact = _write(tmp_path / "a.json", {"spec_id": "x"})
    code, out = _run(["emit-receipt", "--artifact", str(artifact), "--allow-hash-only"], capsys)
    assert code == 0, out
    assert "VERIFIED_LIMITED" in out


# ---------------------------------------------------------------------------
# Structure-only checks name what they did not check
# ---------------------------------------------------------------------------

VECTORS = REPO / "specora_verify" / "vectors"


def test_receipt_verify_reports_signature_not_checked(capsys):
    path = VECTORS / "anchor-receipts" / "anchor-receipt-1.0.0.json"
    code, out = _run(["receipt", "verify", str(path)], capsys)
    assert code == 1, out
    assert "VERIFIED_LIMITED" in out and "signatures were NOT checked" in out


def test_stp_certify_verify_reports_evidence_not_checked(capsys):
    path = VECTORS / "stp-certification" / "compatible" / "stp-certification-attestation-1.0.0.json"
    code, out = _run(["stp", "certify", "verify", str(path)], capsys)
    assert code == 1, out
    assert "VERIFIED_LIMITED" in out and "evidence NOT checked" in out


# ---------------------------------------------------------------------------
# Registry snapshot hash covers the file as given
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["top", "witness"])
def test_registry_hash_covers_unknown_fields(where, tmp_path, capsys):
    data = json.loads(
        (REPO / "tests" / "fixtures" / "registry" / "snapshot-valid.json").read_text()
    )
    code, out = _run(
        [
            "registry",
            "verify",
            str(_write(tmp_path / "ok.json", data)),
            "--dangerously-skip-signature",
        ],
        capsys,
    )
    assert code == 0, out
    if where == "top":
        data["injected"] = "x"
    else:
        data["witnesses"][0]["injected"] = "x"
    code, out = _run(
        [
            "registry",
            "verify",
            str(_write(tmp_path / "bad.json", data)),
            "--dangerously-skip-signature",
        ],
        capsys,
    )
    assert code == 2, out


def test_bundle_declared_size_zero_is_compared(tmp_path):
    import zipfile

    from specora_verify.validators.bundle import verify_bundle

    content = b'{"x": 1}'
    manifest = {
        "schema_version": "1.1.0",
        "artifacts": [{"name": "a.json", "sha256": _sha(content), "size_bytes": 0}],
    }
    path = tmp_path / "b.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("a.json", content)
    result = verify_bundle(path)
    assert not result.valid


# ---------------------------------------------------------------------------
# Mirror commands always recompute each anchor's own hash, key or no key
# ---------------------------------------------------------------------------


def _tampered(key, index: int = 1, previous: str = GENESIS) -> dict:
    anchor = _anchor(index, previous, key)
    anchor["chain_head_hash"] = _sha(b"edited after hashing")
    return anchor


class TestMirrorHashAlwaysChecked:
    @pytest.mark.parametrize("extra", [["--skip-signatures"], []])
    def test_latest_tampered_body_fails(self, tmp_path, capsys, ed25519_key, extra):
        key, _ = ed25519_key
        argv = _latest(tmp_path, _tampered(key))
        code, out = _run([*argv, *extra], capsys)
        assert code == 2, out
        assert "hash mismatch" in out.lower()

    @pytest.mark.parametrize("extra", [["--skip-signatures"], []])
    def test_anchors_tampered_body_fails(self, tmp_path, capsys, ed25519_key, extra):
        key, _ = ed25519_key
        anchors = _chain_of(key, 2)
        bad = dict(anchors[1])
        bad["chain_head_hash"] = _sha(b"edited after hashing")
        argv = _anchor_dirs(tmp_path, [anchors[0], bad])
        code, out = _run([*argv, *extra], capsys)
        assert code == 2, out
        assert "hash mismatch" in out.lower()


# ---------------------------------------------------------------------------
# Options that contradict each other are refused, not silently resolved
# ---------------------------------------------------------------------------

AID_VECTORS = REPO / "specora_verify" / "vectors" / "agent-identity"


class TestConflictingOptions:
    def test_agent_identity_two_issuer_keys(self, tmp_path, capsys):
        issuer = json.loads((AID_VECTORS / "ISSUER.json").read_text())
        key_hex = issuer["issuer_public_key_hex"]
        key_file = _write(tmp_path / "issuer.hex", "00" * 32)
        code, out = _run(
            [
                "agent-identity",
                "verify",
                str(AID_VECTORS / "valid.json"),
                "--issuer-key-hex",
                key_hex,
                "--issuer-key-file",
                str(key_file),
            ],
            capsys,
        )
        assert code == 3, out

    def test_external_anchor_key_with_skip(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        anchor = _write(tmp_path / "a.json", _anchor(1, GENESIS, key))
        code, out = _run(
            [
                "verify-external-anchor",
                str(anchor),
                "--public-key",
                str(pem),
                "--skip-signature",
            ],
            capsys,
        )
        assert code == 3, out

    def test_verify_log_key_with_skip(self, tmp_path, capsys, ed25519_key):
        _, pem = ed25519_key
        log = _write(tmp_path / "log.json", "[]")
        code, out = _run(
            ["verify-log", "--log", str(log), "--public-key", str(pem), "--skip-signatures"],
            capsys,
        )
        assert code == 3, out


class TestKeyWithSkipRefused:
    """A key given together with a skip flag would be ignored: refuse it."""

    def test_registry_verify(self, tmp_path, capsys, ed25519_key):
        _, pem = ed25519_key
        snap = REPO / "tests" / "fixtures" / "registry" / "snapshot-valid.json"
        code, out = _run(
            [
                "registry",
                "verify",
                str(snap),
                "--public-key",
                str(pem),
                "--dangerously-skip-signature",
            ],
            capsys,
        )
        assert code == 3, out
        assert "CONFLICTING_OPTIONS" in out or "cannot be used together" in out, out

    def test_registry_verify_chain(self, tmp_path, capsys, ed25519_key):
        _, pem = ed25519_key
        chain = REPO / "tests" / "fixtures" / "registry" / "chain"
        code, out = _run(
            [
                "registry",
                "verify-chain",
                str(chain),
                "--public-key",
                str(pem),
                "--dangerously-skip-signature",
            ],
            capsys,
        )
        assert code == 3, out

    def test_verify_external_anchor_chain(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        d = tmp_path / "anchors"
        d.mkdir()
        _write(d / "a1.json", _anchor(1, GENESIS, key))
        code, out = _run(
            [
                "verify-external-anchor-chain",
                str(d),
                "--public-key",
                str(pem),
                "--skip-signatures",
            ],
            capsys,
        )
        assert code == 3, out


class TestReceiptMatchesVerify:
    """emit-receipt and verify give the same result for the same inputs."""

    def _signed(self, tmp_path, key):
        from specora_verify.hash import compute_manifest_hash

        payload = {"records": [{"id": "r1", "decision": "allow"}]}
        artifact = _write(tmp_path / "a.json", payload)
        sig = tmp_path / "a.sig"
        sig.write_text(base64.b64encode(key.sign(compute_manifest_hash(payload).encode())).decode())
        return artifact, sig

    def test_signed_artifact_without_trust_list(self, tmp_path, capsys, ed25519_key):
        key, pem = ed25519_key
        artifact, sig = self._signed(tmp_path, key)
        flags = ["--artifact", str(artifact), "--signature", str(sig), "--public-key", str(pem)]
        verify_code, _ = _run(["verify", *flags], capsys)
        out_file = tmp_path / "r.json"
        emit_code, out = _run(["emit-receipt", *flags, "--out", str(out_file)], capsys)
        assert emit_code == verify_code == 1, out
        verification = json.loads(out_file.read_text())["verification"]
        assert verification["result"] == "WARN"
        assert verification["verdict"] == "VERIFIED_LIMITED"
        assert verification["trust"]["key_status"] == "unknown"

    def test_hash_only_receipt_does_not_say_pass(self, tmp_path, capsys):
        artifact = _write(tmp_path / "a.json", {"records": [{"id": "r1"}]})
        out_file = tmp_path / "r.json"
        code, out = _run(
            [
                "emit-receipt",
                "--artifact",
                str(artifact),
                "--allow-hash-only",
                "--out",
                str(out_file),
            ],
            capsys,
        )
        assert code == 0, out  # --allow-hash-only accepts the named limitation
        verification = json.loads(out_file.read_text())["verification"]
        assert verification["result"] != "PASS"
        assert verification["verdict"] == "VERIFIED_LIMITED"
        assert verification["limitations"] == ["signatures_not_checked"]


def test_certify_attest_output_is_a_draft_that_verify_rejects(tmp_path, capsys):
    """certify attest writes a draft; it says so, and certify verify does not pass it."""
    from specora_verify.scaffold import generate_scaffold

    bundle = tmp_path / "cb"
    generate_scaffold(bundle, "enterprise", "acme", "1.0.0")
    att = tmp_path / "att.json"
    _, out = _run(
        [
            "certify",
            "attest",
            "--tier",
            "enterprise",
            "--bundle",
            str(bundle),
            "--out",
            str(att),
            "--issued-at",
            "2026-12-01T00:00:00Z",
            "--integration-name",
            "acme",
            "--integration-version",
            "1.0.0",
        ],
        capsys,
    )
    assert "Draft:" in out, out
    code, out = _run(["certify", "verify", str(att), "--bundle", str(bundle)], capsys)
    assert code == 2, out
