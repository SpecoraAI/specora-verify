"""CLI tests for `specora-verify regulatory-export verify`.

Runs the command on the golden vector the reference implementation sealed
and signed, with each way of supplying the public key, and pins the 2.0
verdicts and exit codes: VERIFIED (0) only with a pinned key,
VERIFIED_LIMITED (1, or 2 under --ci) for an unpinned or retired key, FAILED
(2) for any tampering, a missing attestation, a rejected field or a revoked
key, and ERROR or NOT_VERIFIED (3) when no verdict can be reached.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from specora_verify.cli import main  # noqa: E402
from specora_verify.errors import EXIT_ERROR, EXIT_FAIL, EXIT_PASS, EXIT_WARN  # noqa: E402
from specora_verify.fingerprint import compute_key_fingerprint  # noqa: E402
from tests.test_core_without_crypto import _cli_without_crypto  # noqa: E402

VECTORS_DIR = (
    Path(__file__).resolve().parent.parent / "specora_verify" / "vectors" / "regulatory-export"
)
EXPORT = VECTORS_DIR / "export.json"
PEM = VECTORS_DIR / "public-key.pem"
KEYS = VECTORS_DIR / "public-keys.json"
EXPECTED = json.loads((VECTORS_DIR / "expected.json").read_text(encoding="utf-8"))
FINGERPRINT = compute_key_fingerprint(base64.b64decode(EXPECTED["public_key_base64"]))
PIN = ["--expect-fingerprint", FINGERPRINT]


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    captured = capsys.readouterr()
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code, captured.out, captured.err


def _json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code, out, err = _run(["--format", "json", *argv], capsys)
    doc = json.loads(out)
    assert isinstance(doc, dict)
    assert "{" not in err, err
    assert doc["exit_code"] == code
    return code, doc


def _write_export(tmp_path: Path, name: str, **changes: Any) -> Path:
    export = json.loads(EXPORT.read_text(encoding="utf-8"))
    export.update(changes)
    path = tmp_path / name
    path.write_text(json.dumps(export), encoding="utf-8")
    return path


def _keys_with(tmp_path: Path, **changes: Any) -> Path:
    document = json.loads(KEYS.read_text(encoding="utf-8"))
    document["keys"][0].update(changes)
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _verify(*args: str) -> list[str]:
    return ["regulatory-export", "verify", *args]


class TestVerified:
    def test_pinned_pem_key_file(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = _run(_verify(str(EXPORT), "--public-key-file", str(PEM), *PIN), capsys)
        assert code == EXIT_PASS
        lines = out.strip().splitlines()
        assert lines[-1] == "Verdict: VERIFIED"
        assert "recomputed from the export" in out
        assert "It is not a finding that any control is met." in out
        assert "Pinned: the key matches" in out

    @pytest.mark.parametrize("encoding", ["base64", "hex"])
    def test_pinned_key_file_in_other_encodings(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], encoding: str
    ) -> None:
        raw = base64.b64decode(EXPECTED["public_key_base64"])
        text = EXPECTED["public_key_base64"] if encoding == "base64" else raw.hex()
        key_file = tmp_path / "key.txt"
        key_file.write_text(text + "\n", encoding="utf-8")
        code, _, _ = _run(_verify(str(EXPORT), "--public-key-file", str(key_file), *PIN), capsys)
        assert code == EXIT_PASS

    def test_pinned_key_from_public_keys_document(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(KEYS), *PIN), capsys)
        assert code == EXIT_PASS
        assert (doc["verdict"], doc["limitations"], doc["valid"]) == ("VERIFIED", [], True)
        assert doc["key_id"] == "synthetic-test-key-1"
        assert doc["key_status"] == "active"
        assert doc["export_sha256"] == EXPECTED["export_sha256"]
        assert doc["key_source"]["supplied_via"] == "--public-keys-json"
        assert doc["key_source"]["pinned_trust_anchor_checked"] is True
        assert "verification" not in doc

    def test_pin_with_prefix_and_colons(self, capsys: pytest.CaptureFixture[str]) -> None:
        pin = "sha256:" + ":".join(FINGERPRINT[i : i + 2] for i in range(0, 64, 2))
        code, _, _ = _run(
            _verify(str(EXPORT), "--public-key-file", str(PEM), "--expect-fingerprint", pin),
            capsys,
        )
        assert code == EXIT_PASS


class TestLimited:
    @pytest.mark.parametrize(
        "key", [["--public-key-file", str(PEM)], ["--public-keys-json", str(KEYS)]]
    )
    def test_unpinned_key_is_limited(
        self, capsys: pytest.CaptureFixture[str], key: list[str]
    ) -> None:
        code, doc = _json(_verify(str(EXPORT), *key), capsys)
        assert code == EXIT_WARN
        assert (doc["verdict"], doc["limitations"]) == ("VERIFIED_LIMITED", ["key_not_pinned"])
        code, doc = _json(["--ci", *_verify(str(EXPORT), *key)], capsys)
        assert code == EXIT_FAIL
        assert doc["verdict"] == "VERIFIED_LIMITED"
        assert doc["ci_mode"]["mapped_status"] == "FAIL"

    def test_unpinned_text_names_the_limitation(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = _run(_verify(str(EXPORT), "--public-key-file", str(PEM)), capsys)
        assert code == EXIT_WARN
        assert out.strip().splitlines()[-1].startswith("Verdict: VERIFIED_LIMITED (key NOT pinned")
        assert "Status:         PASS, but the verdict is VERIFIED_LIMITED" in out

    def test_retired_key_is_limited_even_when_pinned(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        keys = _keys_with(tmp_path, status="retired")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys), *PIN), capsys)
        assert code == EXIT_WARN
        assert (doc["verdict"], doc["limitations"]) == ("VERIFIED_LIMITED", ["key_retired"])
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys)), capsys)
        assert code == EXIT_WARN
        assert doc["limitations"] == ["key_retired", "key_not_pinned"]


class TestFailed:
    def test_tampered_export(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        tampered = _write_export(tmp_path, "tampered.json", industry="finance")
        code, out, _ = _run(_verify(str(tampered), "--public-key-file", str(PEM), *PIN), capsys)
        assert code == EXIT_FAIL
        assert "Reason:         export content does not match its seal" in out
        assert out.strip().splitlines()[-1] == "Verdict: FAILED"

    @pytest.mark.parametrize("field", ["compliance_score", "controls_gaps"])
    def test_score_or_count_field(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str
    ) -> None:
        scored = _write_export(tmp_path, "scored.json", **{field: None})
        code, doc = _json(_verify(str(scored), "--public-keys-json", str(KEYS), *PIN), capsys)
        assert code == EXIT_FAIL
        assert doc["verdict"] == "FAILED"
        assert doc["reason"] == f"export carries fields that are not part of the v1 format: {field}"

    def test_unattested_export(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        unattested = _write_export(tmp_path, "unattested.json", attestation_signature=None)
        code, doc = _json(_verify(str(unattested), "--public-key-file", str(PEM), *PIN), capsys)
        assert code == EXIT_FAIL
        assert doc["reason"] == "export is not attested"

    def test_unattested_export_fails_before_key_lookup(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # No attestation means no key id to look up: still FAILED, not ERROR.
        unattested = _write_export(
            tmp_path, "u.json", attestation_signature=None, attestation_key_id=None
        )
        code, doc = _json(_verify(str(unattested), "--public-keys-json", str(KEYS)), capsys)
        assert code == EXIT_FAIL
        assert doc["reason"] == "export is not attested"

    def test_revoked_key(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        keys = _keys_with(tmp_path, status="revoked")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys), *PIN), capsys)
        assert code == EXIT_FAIL
        assert doc["verdict"] == "FAILED"
        assert "revoked" in doc["reason"]

    def test_attested_outside_key_window(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        keys = _keys_with(tmp_path, not_after="2026-02-01T00:00:00Z")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys), *PIN), capsys)
        assert code == EXIT_FAIL
        assert "not_after" in doc["reason"]

    def test_wrong_pin(self, capsys: pytest.CaptureFixture[str]) -> None:
        argv = _verify(
            str(EXPORT), "--public-key-file", str(PEM), "--expect-fingerprint", "ab" * 32
        )
        code, doc = _json(argv, capsys)
        assert code == EXIT_FAIL
        assert doc["error"]["code"] == "KEY_FINGERPRINT_MISMATCH"

    def test_repeated_key_in_export(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        text = EXPORT.read_text(encoding="utf-8")
        dup = tmp_path / "dup.json"
        dup.write_text(text.replace('{\n  "anchor_id"', '{\n  "industry": "x",\n  "anchor_id"', 1))
        code, doc = _json(_verify(str(dup), "--public-key-file", str(PEM), *PIN), capsys)
        assert code == EXIT_FAIL
        assert doc["error"]["code"] == "DUPLICATE_KEY"

    def test_repeated_key_in_public_keys_document(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        keys = tmp_path / "keys.json"
        keys.write_text('{"keys": [], "keys": []}', encoding="utf-8")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys)), capsys)
        assert code == EXIT_FAIL
        assert doc["error"]["code"] == "DUPLICATE_KEY"

    def test_export_not_an_object(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        path = tmp_path / "list.json"
        path.write_text("[]", encoding="utf-8")
        code, doc = _json(_verify(str(path), "--public-key-file", str(PEM)), capsys)
        assert code == EXIT_FAIL
        assert doc["error"]["code"] == "NOT_AN_OBJECT"


class TestNoVerdict:
    def test_requires_a_key_source(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, doc = _json(_verify(str(EXPORT)), capsys)
        assert code == EXIT_ERROR
        assert (doc["verdict"], doc["error"]["code"]) == ("ERROR", "USAGE_ERROR")

    def test_both_key_sources_conflict(self, capsys: pytest.CaptureFixture[str]) -> None:
        argv = _verify(str(EXPORT), "--public-key-file", str(PEM), "--public-keys-json", str(KEYS))
        code, doc = _json(argv, capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "CONFLICTING_OPTIONS"

    def test_missing_export_file(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        argv = _verify(str(tmp_path / "nope.json"), "--public-key-file", str(PEM))
        code, doc = _json(argv, capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "FILE_NOT_FOUND"

    @pytest.mark.parametrize("option", ["--public-key-file", "--public-keys-json"])
    def test_missing_key_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str
    ) -> None:
        code, doc = _json(_verify(str(EXPORT), option, str(tmp_path / "missing")), capsys)
        assert code == EXIT_ERROR
        assert doc["verdict"] == "ERROR"

    @pytest.mark.parametrize("option", ["--public-key-file", "--public-keys-json"])
    def test_key_option_naming_a_directory(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str
    ) -> None:
        code, doc = _json(_verify(str(EXPORT), option, str(tmp_path)), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "USAGE_ERROR"

    @pytest.mark.parametrize("option", ["--public-key-file", "--public-keys-json"])
    def test_empty_key_path(self, capsys: pytest.CaptureFixture[str], option: str) -> None:
        code, _, err = _run(_verify(str(EXPORT), option, ""), capsys)
        assert code == EXIT_ERROR
        assert "needs a file path" in err

    def test_oversized_key_file(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        big = tmp_path / "big.json"
        big.write_bytes(b" " * (4 << 20) + b"{}")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(big)), capsys)
        assert code == EXIT_ERROR
        assert "larger than" in doc["error"]["message"]

    def test_unknown_key_id(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        keys = _keys_with(tmp_path, public_key_id="some-other-key")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys)), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "PUBLIC_KEYS_ERROR"

    def test_unknown_key_status(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        keys = _keys_with(tmp_path, status="suspended")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys), *PIN), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "PUBLIC_KEYS_ERROR"

    @pytest.mark.parametrize("content", ["true", "1", "2", "3", "null", "[]", '"keys"'])
    def test_public_keys_document_that_is_not_an_object(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
    ) -> None:
        # Any JSON value is parsed; none of them may be taken for an exit code.
        keys = tmp_path / "keys.json"
        keys.write_text(content, encoding="utf-8")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys), *PIN), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "PUBLIC_KEYS_ERROR"

    def test_unparseable_public_keys_document(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        keys = tmp_path / "keys.json"
        keys.write_text("{not json", encoding="utf-8")
        code, doc = _json(_verify(str(EXPORT), "--public-keys-json", str(keys)), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "PARSE_ERROR"

    @pytest.mark.parametrize("content", ["not a key", "AAAA"])
    def test_key_file_that_is_not_a_key(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
    ) -> None:
        key_file = tmp_path / "key.txt"
        key_file.write_text(content, encoding="utf-8")
        code, doc = _json(_verify(str(EXPORT), "--public-key-file", str(key_file)), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "KEY_LOAD_ERROR"

    def test_small_order_key_is_refused(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_file = tmp_path / "identity.b64"
        key_file.write_text(base64.b64encode(bytes([1]) + bytes(31)).decode(), encoding="utf-8")
        code, doc = _json(_verify(str(EXPORT), "--public-key-file", str(key_file)), capsys)
        assert code == EXIT_ERROR
        assert doc["error"]["code"] == "KEY_LOAD_ERROR"
        assert "small order" in doc["error"]["message"]

    def test_incomplete_command(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, doc = _json(["regulatory-export"], capsys)
        assert code == EXIT_ERROR
        assert doc["verdict"] == "ERROR"

    def test_without_crypto_is_not_verified(self) -> None:
        proc = _cli_without_crypto(
            "--format",
            "json",
            "regulatory-export",
            "verify",
            str(EXPORT),
            "--public-keys-json",
            str(KEYS),
            *PIN,
        )
        assert proc.returncode == EXIT_ERROR, proc.stdout + proc.stderr
        doc = json.loads(proc.stdout)
        assert (doc["verdict"], doc["error"]["code"]) == ("NOT_VERIFIED", "CRYPTO_MISSING")
