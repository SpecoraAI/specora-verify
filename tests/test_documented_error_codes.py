"""Every invariant code the tool can print is listed in docs/api.md, and only those."""

from __future__ import annotations

import ast
import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent

_CODE = re.compile(r"\b(INV-[A-Z]+(?:-[A-Z]+)*-[0-9]+)\b")
_IN_TABLE = re.compile(r"^\| `(INV-[A-Z]+(?:-[A-Z]+)*-[0-9]+)` \|", re.MULTILINE)


def _strings(tree: ast.AST) -> list[str]:
    """String constants that can reach output: every one except docstrings."""
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and id(node) not in docstrings
    ]  # fmt: skip


def _printed_codes() -> set[str]:
    codes: set[str] = set()
    for path in (_REPO_ROOT / "specora_verify").rglob("*.py"):
        for text in _strings(ast.parse(path.read_text(encoding="utf-8"))):
            codes.update(_CODE.findall(text))
    return codes


def test_every_printed_invariant_code_is_documented():
    documented = set(_IN_TABLE.findall((_REPO_ROOT / "docs" / "api.md").read_text()))
    assert _printed_codes() == documented


def test_the_scan_finds_codes_in_messages_only():
    source = '''
"""Module docstring (INV-ANCHOR-001)."""
def check(x):
    """Docstring (INV-ANCHOR-002)."""
    # comment (INV-ANCHOR-003)
    return f"Witness revoked (INV-ANCHOR-016): {x}"
'''
    found = {code for text in _strings(ast.parse(source)) for code in _CODE.findall(text)}
    assert found == {"INV-ANCHOR-016"}
