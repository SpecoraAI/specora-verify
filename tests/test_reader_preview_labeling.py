"""A reader without a named provider export behind it is labeled and warns.

Every reader in this package has been tested with synthetic records. None has
been tested with an export taken from the provider, so every one carries the
`[preview]` label: a per-reader flag, a `--help` label, and a one-line stderr
warning when `read` runs.
"""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from specora_verify.cli import main
from specora_verify.errors import EXIT_PASS
from specora_verify.readers import (
    PREVIEW_WARNING,
    available_readers,
    is_preview_reader,
)

OPENAI_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures" / "openai_compliance" / "minimal-valid.json"
)
LANGSMITH_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures" / "langsmith" / "minimal-valid.json"
)
ANTHROPIC_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures" / "anthropic" / "minimal-valid.jsonl"
)


def _run(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code


def test_every_reader_is_a_preview_reader() -> None:
    for name in available_readers():
        assert is_preview_reader(name) is True, name
    # Unknown readers default to non-preview rather than raising.
    assert is_preview_reader("does-not-exist") is False


def test_every_registered_reader_declares_preview_status() -> None:
    # No reader may be ambiguous about validation status.
    from specora_verify.readers import READERS

    for name in available_readers():
        assert hasattr(READERS[name], "preview"), f"{name} missing preview flag"
        assert isinstance(READERS[name].preview, bool)


def test_openai_read_emits_preview_warning(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "openai",
            "--input",
            str(OPENAI_FIXTURE),
            "--key-id",
            "spk-test-preview",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "[preview]" in err
    assert PREVIEW_WARNING in err


def test_langsmith_read_emits_preview_warning(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "langsmith",
            "--input",
            str(LANGSMITH_FIXTURE),
            "--key-id",
            "spk-test-preview",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "[preview]" in err
    assert PREVIEW_WARNING in err


def test_anthropic_read_emits_preview_warning(tmp_path: Path, capsys) -> None:
    out = tmp_path / "bundle.json"
    code = _run(
        [
            "read",
            "anthropic",
            "--input",
            str(ANTHROPIC_FIXTURE),
            "--key-id",
            "spk-test-preview",
            "--out",
            str(out),
        ]
    )
    assert code == EXIT_PASS
    err = capsys.readouterr().err
    assert "[preview]" in err
    assert PREVIEW_WARNING in err


def test_read_help_labels_preview_readers() -> None:
    buf = io.StringIO()
    with redirect_stdout(buf), pytest.raises(SystemExit):
        main(["read", "--help"])
    help_text = buf.getvalue()
    # argparse may put the help text on the line after the name.
    lines = [line.strip() for line in help_text.splitlines()]
    for name in available_readers():
        at = next(i for i, line in enumerate(lines) if line.split(" ")[0] == name)
        assert "[preview]" in " ".join(lines[at : at + 2]), name
