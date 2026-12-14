"""CLI tests for `specora-verify regulatory-export verify`.

Runs the command on the golden vector the platform reference implementation
sealed and signed, with each supported way of supplying the public key, and
pins the exit codes: PASS 0, FAIL on any tampering or a missing attestation,
and a usage error when no usable key is given.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.errors import EXIT_ERROR, EXIT_FAIL, EXIT_PASS

VECTORS_DIR = (
    Path(__file__).resolve().parent.parent / "specora_verify" / "vectors" / "regulatory-export"
)
EXPORT = VECTORS_DIR / "export.json"
PEM = VECTORS_DIR / "public-key.pem"
KEYS = VECTORS_DIR / "public-keys.json"


def _run(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code


def test_pass_with_pem_key_file(capsys: pytest.CaptureFixture[str]) -> None:
    code = _run(["regulatory-export", "verify", str(EXPORT), "--public-key-file", str(PEM)])
    assert code == EXIT_PASS
    out = capsys.readouterr().out
    assert "verification: PASS" in out
    assert "recomputed from the export" in out


def test_pass_with_base64_key_file(tmp_path: Path) -> None:
    expected = json.loads((VECTORS_DIR / "expected.json").read_text(encoding="utf-8"))
    key_file = tmp_path / "key.b64"
    key_file.write_text(expected["public_key_base64"] + "\n", encoding="utf-8")
    code = _run(["regulatory-export", "verify", str(EXPORT), "--public-key-file", str(key_file)])
    assert code == EXIT_PASS


def test_pass_with_public_keys_document(capsys: pytest.CaptureFixture[str]) -> None:
    code = _run(
        [
            "--format",
            "json",
            "regulatory-export",
            "verify",
            str(EXPORT),
            "--public-keys-json",
            str(KEYS),
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert payload["verification"] == "PASS"
    assert payload["key_id"] == "synthetic-test-key-1"
    assert payload["export_sha256"] == json.loads(EXPORT.read_text())["export_sha256"]


def test_fail_on_tampered_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    export["industry"] = "finance"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(export), encoding="utf-8")
    code = _run(["regulatory-export", "verify", str(tampered), "--public-key-file", str(PEM)])
    assert code == EXIT_FAIL
    assert "does not match its seal" in capsys.readouterr().err


def test_fail_on_score_added_to_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    export["compliance_score"] = 1.0
    scored = tmp_path / "scored.json"
    scored.write_text(json.dumps(export), encoding="utf-8")
    code = _run(["regulatory-export", "verify", str(scored), "--public-key-file", str(PEM)])
    assert code == EXIT_FAIL
    assert "not part of the v1 format: compliance_score" in capsys.readouterr().err


def test_fail_on_unattested_export(tmp_path: Path) -> None:
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    export["attestation_signature"] = None
    unattested = tmp_path / "unattested.json"
    unattested.write_text(json.dumps(export), encoding="utf-8")
    code = _run(["regulatory-export", "verify", str(unattested), "--public-key-file", str(PEM)])
    assert code == EXIT_FAIL


def test_revoked_key_is_a_usage_error(tmp_path: Path) -> None:
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    export["attestation_key_id"] = "synthetic-retired-key-0"
    other = tmp_path / "other-key.json"
    other.write_text(json.dumps(export), encoding="utf-8")
    code = _run(["regulatory-export", "verify", str(other), "--public-keys-json", str(KEYS)])
    assert code == EXIT_ERROR


def test_requires_a_key_source() -> None:
    assert _run(["regulatory-export", "verify", str(EXPORT)]) == EXIT_ERROR


def test_missing_export_file_is_a_usage_error(tmp_path: Path) -> None:
    code = _run(
        ["regulatory-export", "verify", str(tmp_path / "nope.json"), "--public-key-file", str(PEM)]
    )
    assert code == EXIT_ERROR


def test_unreadable_key_file_is_a_usage_error(tmp_path: Path) -> None:
    code = _run(
        [
            "regulatory-export",
            "verify",
            str(EXPORT),
            "--public-key-file",
            str(tmp_path / "missing.pem"),
        ]
    )
    assert code == EXIT_ERROR
