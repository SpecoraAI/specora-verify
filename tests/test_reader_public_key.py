"""read and run refuse --public-key for readers that cannot use it.

Only the anthropic reader verifies upstream per-record signatures. The other
readers have nothing to check a key against, so a key given to them is an
error, not a warning: the command must not look as if it checked something.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from specora_verify.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
INPUTS = {
    "cloudtrail": FIXTURES / "cloudtrail" / "minimal-valid.json",
    "azure-cl": FIXTURES / "azure_cl" / "minimal-valid.json",
    "langsmith": FIXTURES / "langsmith" / "minimal-valid.json",
    "openai": FIXTURES / "openai_compliance" / "minimal-valid.json",
}


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "upstream.pub"
    path.write_text("00" * 32 + "\n")
    return path


@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_read_refuses_unused_public_key(provider, key_file, tmp_path, capsys):
    out = tmp_path / "bundle.json"
    code, text = _run(
        [
            "read",
            provider,
            "--input",
            str(INPUTS[provider]),
            "--key-id",
            "k",
            "--public-key",
            str(key_file),
            "--out",
            str(out),
        ],
        capsys,
    )
    assert code == 3, text
    assert "USAGE_ERROR" in text, text
    assert not out.exists()


@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_read_without_public_key_still_works(provider, tmp_path, capsys):
    out = tmp_path / "bundle.json"
    code, text = _run(
        ["read", provider, "--input", str(INPUTS[provider]), "--key-id", "k", "--out", str(out)],
        capsys,
    )
    assert code == 0, text


@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_run_refuses_unused_public_key(provider, key_file, tmp_path, capsys):
    private = tmp_path / "signing.pem"
    private.write_text("not read before the usage check\n")
    code, text = _run(
        [
            "run",
            "--provider",
            provider,
            "--input",
            str(INPUTS[provider]),
            "--key-id",
            "k",
            "--private-key",
            str(private),
            "--out",
            str(tmp_path / "out"),
            "--public-key",
            str(key_file),
        ],
        capsys,
    )
    assert code == 3, text
    assert "USAGE_ERROR" in text, text
    assert not (tmp_path / "out").exists()
