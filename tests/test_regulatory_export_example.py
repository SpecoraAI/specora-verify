"""The regulatory export example must run green offline in CI."""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from specora_verify.fingerprint import compute_key_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = REPO_ROOT / "examples" / "verify-regulatory-export.sh"
VECTORS_DIR = REPO_ROOT / "specora_verify" / "vectors" / "regulatory-export"

pytest.importorskip("cryptography", reason="the example checks a signature (CI installs [all])")


def test_example_pins_the_vector_key() -> None:
    expected = json.loads((VECTORS_DIR / "expected.json").read_text(encoding="utf-8"))
    fingerprint = compute_key_fingerprint(base64.b64decode(expected["public_key_base64"]))
    script = EXAMPLE.read_text(encoding="utf-8")
    assert re.search(rf'SYNTHETIC_KEY_FINGERPRINT="{fingerprint}"', script)
    readme = (VECTORS_DIR / "README.md").read_text(encoding="utf-8")
    assert fingerprint in readme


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
    assert "Verdict: VERIFIED\n" in proc.stdout
    assert "Verdict: FAILED\n" in proc.stdout
    assert proc.stdout.rstrip().endswith("untouched export VERIFIED, edited export FAILED")
