"""The core verifier needs only the standard library.

Each case runs the CLI in a subprocess in which importing ``cryptography``
fails, as on an install without the [crypto] extra. Hash and canonicalization
checks still pass; anything that needs a signature check fails closed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCK = (
    "import sys; sys.modules['cryptography'] = None; sys.modules['nacl'] = None; "
    "from specora_verify.cli import main; main(sys.argv[1:])"
)


def _cli_without_crypto(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-c", BLOCK, *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_vectors_verify_passes_without_crypto() -> None:
    proc = _cli_without_crypto("vectors", "verify")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_signature_check_fails_closed_without_crypto() -> None:
    vec = ROOT / "specora_verify" / "vectors" / "signature" / "signed-artifact-001"
    proc = _cli_without_crypto(
        "verify",
        "--artifact",
        str(vec / "artifact.json"),
        "--signature",
        str(vec / "signature.b64"),
        "--public-key",
        str(vec / "pubkey.pem"),
    )
    assert proc.returncode == 3, proc.stdout + proc.stderr
    assert "CRYPTO_MISSING" in proc.stdout + proc.stderr
