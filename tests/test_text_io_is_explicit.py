"""Files and output have the same bytes on every platform.

Python's text files translate "\\n" to "\\r\\n" on Windows unless told not
to, and decode with a locale code page unless given an encoding. So every
text read or write in ``specora_verify`` names its encoding, and every text
write (files, and the entry point's stdout and stderr) passes
``newline="\\n"`` (or ``""``). The static check runs everywhere; the output
checks matter most on Windows, where the translation would happen.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "specora_verify"
FIXTURE = ROOT / "tests" / "fixtures" / "anthropic" / "minimal-valid.jsonl"
VECTOR = PACKAGE / "vectors" / "manifest" / "proof-manifest-1.0.0.json"
NO_TRANSLATION = ("\n", "")


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _text_mode(call: ast.Call, position: int) -> str | None:
    """The mode of an open() call, or None for a binary one."""
    mode = _keyword(call, "mode")
    if mode is None and len(call.args) > position:
        mode = call.args[position]
    if mode is None:
        return "r"
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return None if "b" in mode.value else mode.value
    return "?"  # not a literal: must be checked by hand, so report it


def _problems(path: Path) -> list[str]:
    found = []
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        owner = ast.unparse(func.value) if isinstance(func, ast.Attribute) else ""
        where = f"{path.relative_to(ROOT).as_posix()}:{call.lineno}"
        writes = False
        if name in ("read_text", "write_text"):
            writes = name == "write_text"
        elif name == "open" and owner not in ("os", "zf", "zipfile"):
            # builtins/io open(path, mode); Path.open(mode)
            mode = _text_mode(call, 0 if owner and owner not in ("io", "builtins") else 1)
            if mode is None:
                continue
            writes = mode == "?" or any(c in mode for c in "wax+")
        elif name in ("fdopen", "TextIOWrapper"):
            mode = _text_mode(call, 1) if name == "fdopen" else "w"
            if mode is None:
                continue
            writes = True
        else:
            continue
        if _keyword(call, "encoding") is None:
            found.append(f"{where}: {name} without encoding=")
        if writes:
            newline = _keyword(call, "newline")
            if not (isinstance(newline, ast.Constant) and newline.value in NO_TRANSLATION):
                found.append(f'{where}: {name} writes text without newline="\\n"')
    return found


def test_every_text_read_and_write_in_the_package_is_explicit():
    problems = [p for path in sorted(PACKAGE.rglob("*.py")) for p in _problems(path)]
    assert not problems, "\n".join(problems)


def _run(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "specora_verify", *args],
        capture_output=True,
        cwd=ROOT,
        check=False,
    )


def test_out_files_and_stdout_contain_no_carriage_return(tmp_path):
    out = tmp_path / "bundle.json"
    read = _run("read", "anthropic", "--input", str(FIXTURE), "--key-id",
                "spk-e1c8139bffc31826", "--out", str(out))  # fmt: skip
    assert read.returncode == 0, read.stderr
    assert b"\r" not in out.read_bytes()
    assert out.read_bytes().endswith(b"}\n")
    for args in (
        ("canonicalize", str(VECTOR)),
        ("--format", "json", "vectors", "verify"),
        ("vectors", "verify"),
    ):
        run = _run(*args)
        assert run.returncode == 0, (args, run.stderr)
        assert run.stdout and b"\r" not in run.stdout, args
        assert b"\r" not in run.stderr, args


def test_canonicalize_prints_the_canonical_bytes_and_one_newline():
    from specora_verify.canonical import canonical_json_bytes
    from specora_verify.jsonload import loads_strict

    run = _run("canonicalize", str(VECTOR))
    assert run.returncode == 0, run.stderr
    expected = canonical_json_bytes(loads_strict(VECTOR.read_text(encoding="utf-8")))
    assert run.stdout == expected + b"\n"
