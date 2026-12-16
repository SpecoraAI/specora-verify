"""An expected hash that was asked for must be compared, never dropped.

An empty or malformed --expected, --expected-hash or --expected-seal is a
usage error (exit 3): a CI script whose hash variable came out empty must not
get a pass for any file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.validators.manifest import validate_manifest

VECTORS = Path(__file__).resolve().parents[1] / "specora_verify" / "vectors"
MANIFEST = VECTORS / "manifest" / "proof-manifest-1.0.0.json"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    code = excinfo.value.code
    assert isinstance(code, int)
    return code, captured.out + captured.err


def _altered_manifest(tmp_path: Path) -> Path:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    data["extra_field"] = "changed after publication"
    path = tmp_path / "altered.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _stp_message(tmp_path: Path) -> Path:
    from specora_verify.validators.stp_certification import generate_stp_certification_scaffold

    out = tmp_path / "stp-scaffold"
    generate_stp_certification_scaffold(out, "compatible", "acme")
    return out / "samples" / "agent-identity-request.json"


def _commands(tmp_path: Path) -> list[tuple[list[str], str]]:
    stp_cert = (
        VECTORS / "stp-certification" / "compatible" / "stp-certification-attestation-1.0.0.json"
    )
    return [
        (["manifest", "verify", str(_altered_manifest(tmp_path))], "--expected-hash"),
        (["anchor", "verify", str(VECTORS / "anchor" / "anchor-payload-1.0.0.json")], "--expected"),
        (
            ["receipt", "verify", str(VECTORS / "anchor-receipts" / "anchor-receipt-1.0.0.json")],
            "--expected",
        ),
        (
            [
                "certify",
                "verify",
                str(VECTORS / "certification" / "certification-attestation-1.0.0.json"),
            ],
            "--expected",
        ),
        (["stp", "certify", "verify", str(stp_cert)], "--expected"),
        (["stp", "verify", str(_stp_message(tmp_path))], "--expected-seal"),
    ]


@pytest.mark.parametrize("value", ["", "   ", "abc", "A" * 64, "g" * 64, "0" * 63])
def test_empty_or_malformed_expected_value_is_usage_error(value, tmp_path, capsys):
    for argv, option in _commands(tmp_path):
        code, out = _run([*argv, option, value], capsys)
        assert code == 3, (argv, option, value, out)
        assert option in out, out


def test_altered_manifest_with_published_hash_still_fails(tmp_path, capsys):
    published = (VECTORS / "manifest" / "proof-manifest-1.0.0.sha256.txt").read_text().strip()
    code, out = _run(
        ["manifest", "verify", str(_altered_manifest(tmp_path)), "--expected-hash", published],
        capsys,
    )
    assert code == 2, out


def test_library_compares_an_empty_expected_hash():
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    result = validate_manifest(data, expected_hash="")
    assert not result.valid
