"""CLI integration tests for `specora-verify read <provider>`.

Exercises the parser, dispatch, and end-to-end reader flow via the
same entry point that installed users hit.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from specora_verify.canonical import canonical_json_str
from specora_verify.cli import main
from specora_verify.errors import EXIT_ERROR, EXIT_PASS

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "anthropic"
CT_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "cloudtrail"
AZ_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "azure_cl"


def _run(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code


def test_cli_read_anthropic_minimal_to_file(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-test-cli",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["provider"] == "anthropic"
    assert payload["metadata"]["record_count"] == 2
    assert payload["metadata"]["key_id"] == "spk-test-cli"
    captured = capsys.readouterr()
    assert "read anthropic: 2 records" in captured.err


def test_cli_read_anthropic_deterministic_across_runs(tmp_path: Path) -> None:
    out_a = tmp_path / "a.json"
    out_b = tmp_path / "b.json"
    for out in (out_a, out_b):
        code = _run(
            [
                "read",
                "anthropic",
                "--input",
                str(FIXTURE_DIR / "minimal-valid.jsonl"),
                "--key-id",
                "spk-deterministic",
                "--out",
                str(out),
            ]
        )
        assert code == EXIT_PASS
    assert out_a.read_bytes() == out_b.read_bytes()


def test_cli_read_anthropic_stdout_canonical(tmp_path: Path, capsys) -> None:
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-stdout",
        ]
    )
    assert code == EXIT_PASS
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    # Stdout output must be canonical (sorted keys, compact, no whitespace).
    assert out == canonical_json_str(payload)
    assert payload["metadata"]["record_count"] == 2


def test_cli_read_anthropic_strict_malformed_errors(tmp_path: Path, capsys) -> None:
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "malformed.jsonl"),
            "--key-id",
            "spk-strict",
        ]
    )
    assert code == EXIT_ERROR


def test_cli_read_anthropic_non_strict_recovers(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "malformed.jsonl"),
            "--key-id",
            "spk-non-strict",
            "--non-strict",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["record_count"] == 3
    err = capsys.readouterr().err
    assert "3 records" in err
    assert "2 warnings" in err


@pytest.mark.skipif(
    importlib.util.find_spec("cryptography") is None, reason="needs the [crypto] extra"
)
def test_cli_read_anthropic_with_upstream_public_key(tmp_path: Path) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-key-check",
            "--public-key",
            str(FIXTURE_DIR / "keys" / "public.hex"),
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS


# ---------------------------------------------------------------------------
# GAP-15: upstream-signature verification status (warning + bundle metadata)
# ---------------------------------------------------------------------------


def test_cli_read_anthropic_unverified_signatures_warn(tmp_path: Path, capsys) -> None:
    """Signed export read WITHOUT --public-key warns and flags the bundle."""
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-unverified",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "NOT verified" in err
    assert "--public-key" in err
    assert "upstream_signatures=present_unverified" in err
    # Bundle metadata records the unverified status.
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["upstream_signatures"] == "present_unverified"


@pytest.mark.skipif(
    importlib.util.find_spec("cryptography") is None, reason="needs the [crypto] extra"
)
def test_cli_read_anthropic_verified_signatures_no_warn(tmp_path: Path, capsys) -> None:
    """Signed export read WITH --public-key flags the bundle 'verified', no warning."""
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-verified",
            "--public-key",
            str(FIXTURE_DIR / "keys" / "public.hex"),
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "NOT verified" not in err
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["upstream_signatures"] == "verified"


def test_cli_read_unsigned_upstream_flags_absent(tmp_path: Path, capsys) -> None:
    """A reader whose upstream has no per-record signatures flags 'absent', no warning."""
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "cloudtrail",
            "--input",
            str(CT_FIXTURE_DIR / "minimal-valid.json"),
            "--key-id",
            "spk-ct-absent",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "NOT verified" not in err
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["upstream_signatures"] == "absent"


def test_cli_read_anthropic_unverified_json_summary(tmp_path: Path, capsys) -> None:
    """The --format json stderr summary carries the upstream_signatures status."""
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "--format",
            "json",
            "read",
            "anthropic",
            "--input",
            str(FIXTURE_DIR / "minimal-valid.jsonl"),
            "--key-id",
            "spk-json-summary",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    # The last non-empty stderr line is the JSON summary dict.
    err_lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    summary = json.loads(err_lines[-1])
    assert summary["upstream_signatures"] == "present_unverified"


# ---------------------------------------------------------------------------
# CloudTrail CLI integration tests
# ---------------------------------------------------------------------------


def test_cli_read_cloudtrail_minimal_to_file(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "cloudtrail",
            "--input",
            str(CT_FIXTURE_DIR / "minimal-valid.json"),
            "--key-id",
            "spk-ct-cli",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["provider"] == "cloudtrail"
    assert payload["metadata"]["record_count"] == 2
    assert payload["metadata"]["key_id"] == "spk-ct-cli"
    assert payload["records"][0]["decision"]["formal_verdict"] == "valid"
    captured = capsys.readouterr()
    assert "read cloudtrail: 2 records" in captured.err


def test_cli_read_cloudtrail_deterministic_across_runs(tmp_path: Path) -> None:
    out_a = tmp_path / "a.json"
    out_b = tmp_path / "b.json"
    for out in (out_a, out_b):
        code = _run(
            [
                "read",
                "cloudtrail",
                "--input",
                str(CT_FIXTURE_DIR / "minimal-valid.json"),
                "--key-id",
                "spk-ct-deterministic",
                "--out",
                str(out),
            ]
        )
        assert code == EXIT_PASS
    assert out_a.read_bytes() == out_b.read_bytes()


def test_cli_read_cloudtrail_strict_malformed_errors(tmp_path: Path, capsys) -> None:
    code = _run(
        [
            "read",
            "cloudtrail",
            "--input",
            str(CT_FIXTURE_DIR / "malformed.json"),
            "--key-id",
            "spk-ct-strict",
        ]
    )
    assert code == EXIT_ERROR


def test_cli_read_cloudtrail_non_strict_recovers(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "cloudtrail",
            "--input",
            str(CT_FIXTURE_DIR / "malformed.json"),
            "--key-id",
            "spk-ct-non-strict",
            "--non-strict",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["record_count"] == 3
    err = capsys.readouterr().err
    assert "3 records" in err
    assert "2 warnings" in err


# ---------------------------------------------------------------------------
# Azure Confidential Ledger CLI integration tests
# ---------------------------------------------------------------------------


def test_cli_read_azure_cl_minimal_to_file(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "azure-cl",
            "--input",
            str(AZ_FIXTURE_DIR / "minimal-valid.json"),
            "--key-id",
            "spk-azcl-cli",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["provider"] == "azure-cl"
    assert payload["metadata"]["record_count"] == 2
    assert payload["metadata"]["key_id"] == "spk-azcl-cli"
    # TEE attestation rides first-class.
    assert payload["records"][0]["tee_attestation"]["enclaveQuote"]
    assert payload["records"][0]["upstream_inclusion_proof"]["signature"]
    captured = capsys.readouterr()
    assert "read azure-cl: 2 records" in captured.err


def test_cli_read_azure_cl_deterministic_across_runs(tmp_path: Path) -> None:
    out_a = tmp_path / "a.json"
    out_b = tmp_path / "b.json"
    for out in (out_a, out_b):
        code = _run(
            [
                "read",
                "azure-cl",
                "--input",
                str(AZ_FIXTURE_DIR / "minimal-valid.json"),
                "--key-id",
                "spk-azcl-deterministic",
                "--out",
                str(out),
            ]
        )
        assert code == EXIT_PASS
    assert out_a.read_bytes() == out_b.read_bytes()


def test_cli_read_azure_cl_strict_malformed_errors(tmp_path: Path, capsys) -> None:
    code = _run(
        [
            "read",
            "azure-cl",
            "--input",
            str(AZ_FIXTURE_DIR / "malformed.json"),
            "--key-id",
            "spk-azcl-strict",
        ]
    )
    assert code == EXIT_ERROR


def test_cli_read_azure_cl_non_strict_recovers(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "azure-cl",
            "--input",
            str(AZ_FIXTURE_DIR / "malformed.json"),
            "--key-id",
            "spk-azcl-non-strict",
            "--non-strict",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["metadata"]["record_count"] == 3
    err = capsys.readouterr().err
    assert "3 records" in err
    assert "2 warnings" in err
