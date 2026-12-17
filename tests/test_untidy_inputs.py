"""Odd inputs end in a clear refusal, never INTERNAL_ERROR or a silent drop."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.jsonload import loads_strict

REGISTRY = Path(__file__).parent / "fixtures" / "registry" / "snapshot-valid.json"


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


@pytest.mark.parametrize("text", ["NaN", "Infinity", "-Infinity", '{"a": NaN}', "[1, Infinity]"])
def test_non_standard_numbers_are_not_json(text):
    with pytest.raises(json.JSONDecodeError):
        loads_strict(text)


def test_bundle_manifest_with_nan_fails_cleanly(tmp_path, capsys):
    rows = b'{"id":"1"}\n'
    digest = hashlib.sha256(rows).hexdigest()
    manifest = (
        '{"schema_version":"1.1.0","x":NaN,"artifacts":'
        f'[{{"name":"r","sha256":"{digest}","size_bytes":{len(rows)}}}]}}'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", manifest)
        zf.writestr("r", rows)
    path = tmp_path / "b.zip"
    path.write_bytes(buf.getvalue())
    code, out = _run(["bundle", "verify", str(path), "--allow-unauthenticated"], capsys)
    assert code == 2, out
    assert "INTERNAL_ERROR" not in out, out


def test_empty_key_path_is_a_usage_error(tmp_path, capsys):
    artifact = tmp_path / "a.json"
    artifact.write_text('{"records": []}')
    sig = tmp_path / "a.sig"
    sig.write_text("x")
    code, out = _run(
        ["verify", "--artifact", str(artifact), "--signature", str(sig), "--public-key", ""],
        capsys,
    )
    assert code == 3, out
    assert "INTERNAL_ERROR" not in out, out
    assert "--public-key: needs a file path, got an empty value" in out, out


def test_empty_issuer_key_hex_with_key_file_is_refused(tmp_path, capsys):
    cert = tmp_path / "cert.json"
    cert.write_text("{}")
    key_file = tmp_path / "issuer.hex"
    key_file.write_text("11" * 32)
    code, out = _run(
        [
            "agent-identity",
            "verify",
            str(cert),
            "--issuer-key-hex",
            "",
            "--issuer-key-file",
            str(key_file),
        ],
        capsys,
    )
    assert code == 3, out
    assert "CONFLICTING_OPTIONS" in out, out


@pytest.mark.parametrize("value", [["active"], {"a": 1}, 1])
def test_registry_status_of_wrong_type_is_reported_plainly(value, tmp_path, capsys):
    snap = json.loads(REGISTRY.read_text())
    snap["witnesses"][0]["status"] = value
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snap))
    code, out = _run(["registry", "verify", str(path), "--dangerously-skip-signature"], capsys)
    assert code == 3, out
    assert "status invalid" in out, out
    assert "set element" not in out and "unhashable" not in out, out
