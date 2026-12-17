"""Edges of the output contract.

- A structural check accepted with ``--allow-unauthenticated`` says NOT
  authenticated on stdout, next to its status, not only on stderr.
- An interrupted ``--format json`` run prints one JSON document, verdict
  ERROR, exit 3, and no traceback.
- JSON inputs that parse in Python but cannot be processed (a number too
  large to hold, an integer too long, nesting too deep) are parse errors,
  never an internal error.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specora_verify import cli
from specora_verify.jsonload import MAX_NESTING, InputShapeError, loads_strict
from tests.test_expected_values import _stp_message

VECTORS = Path(__file__).resolve().parent.parent / "specora_verify" / "vectors"


def _run(argv: list[str], capsys) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out, captured.err


@pytest.mark.parametrize("command", ["manifest", "anchor", "stp"])
def test_an_accepted_unauthenticated_check_says_so_on_stdout(command, tmp_path, capsys):
    path = {
        "manifest": VECTORS / "manifest" / "proof-manifest-1.0.0.json",
        "anchor": VECTORS / "anchor" / "anchor-payload-1.0.0.json",
    }.get(command) or _stp_message(tmp_path)
    code, out, _ = _run([command, "verify", str(path), "--allow-unauthenticated"], capsys)
    assert code == 0
    assert "Verdict: VERIFIED_LIMITED (NOT authenticated" in out
    assert out.rstrip().splitlines()[-1].startswith("Verdict: VERIFIED_LIMITED")


def test_an_interrupted_json_run_prints_one_error_document(monkeypatch, capsys):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_execute", interrupted)
    code, out, err = _run(
        ["--format", "json", "anchor", "verify", str(VECTORS / "anchor" / "x.json")], capsys
    )
    doc = json.loads(out)
    assert code == 3
    assert (doc["verdict"], doc["error"]["code"], doc["exit_code"]) == ("ERROR", "INTERRUPTED", 3)
    assert "Traceback" not in err


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"a": 1e999999}', "too large to hold"),
        ('{"a": -1e400}', "too large to hold"),
        ('{"a": ' + "9" * 5000 + "}", "digits is too long"),
        ('{"a":' * (MAX_NESTING + 1) + "1" + "}" * (MAX_NESTING + 1), "nested more than"),
        ("[" * 100000 + "]" * 100000, "nested"),
    ],
    ids=["huge-float", "huge-negative", "long-int", "deep-object", "very-deep-array"],
)
def test_unprocessable_json_is_a_parse_error(text, message, tmp_path, capsys):
    with pytest.raises(InputShapeError, match=message):
        loads_strict(text)
    path = tmp_path / "hostile.json"
    path.write_text(text)
    code, out, _ = _run(["--format", "json", "anchor", "verify", str(path)], capsys)
    doc = json.loads(out)
    assert code == 3
    assert doc["error"]["code"] == "PARSE_ERROR", doc
    assert "INTERNAL_ERROR" not in out


def test_nesting_up_to_the_limit_is_accepted():
    text = '{"a":' * (MAX_NESTING - 1) + "[1]" + "}" * (MAX_NESTING - 1)
    assert loads_strict(text) is not None
