"""The evidence package example must run green offline in CI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = REPO_ROOT / "examples" / "verify-evidence-package.sh"
VECTORS_DIR = REPO_ROOT / "specora_verify" / "vectors" / "evidence-package"

pytest.importorskip("cryptography", reason="the example checks a signature (CI installs [all])")


def test_example_and_guides_pin_the_vector_key() -> None:
    expected = json.loads((VECTORS_DIR / "expected.json").read_text(encoding="utf-8"))
    fingerprint = expected["key_fingerprint_sha256"]
    script = EXAMPLE.read_text(encoding="utf-8")
    assert f'SYNTHETIC_KEY_FINGERPRINT="{fingerprint}"' in script
    for path in (VECTORS_DIR / "README.md", REPO_ROOT / "docs" / "evidence-package-review.md"):
        assert fingerprint in path.read_text(encoding="utf-8"), path


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="verify-evidence-package.sh is a POSIX shell example; the test invokes "
    "bash and hardcodes a Unix PATH, so it is exercised on Linux/macOS only.",
)
def test_evidence_package_example_exits_zero() -> None:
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
    assert proc.stdout.rstrip().endswith("untouched package VERIFIED, changed package FAILED")
