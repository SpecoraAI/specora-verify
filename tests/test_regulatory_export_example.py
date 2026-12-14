"""The regulatory export example must run green offline in CI."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = REPO_ROOT / "examples" / "verify-regulatory-export.sh"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="verify-regulatory-export.sh is a POSIX shell example; the test invokes "
    "bash and hardcodes a Unix PATH, so it is exercised on Linux/macOS only.",
)
def test_regulatory_export_example_exits_zero() -> None:
    proc = subprocess.run(
        ["bash", str(EXAMPLE)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env={"PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"},
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "edited export rejected" in proc.stdout
    assert proc.stdout.rstrip().endswith("edited export rejected")
