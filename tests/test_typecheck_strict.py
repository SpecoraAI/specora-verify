"""Modules that must pass mypy --strict on their own.

CI runs mypy --strict over the whole package; that run also reports missing
stubs for optional network extras, which depend on the environment. This
test pins the modules whose own code must type-check, so a regression shows
up in the test suite and not only in CI.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
STRICT_MODULES = ["specora_verify/validators/manifest.py"]


@pytest.mark.parametrize("module", STRICT_MODULES)
def test_module_passes_mypy_strict(module: str) -> None:
    pytest.importorskip("mypy")
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "--strict", module],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
