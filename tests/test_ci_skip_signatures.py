"""--ci refuses every flag that skips signature checks.

registry and witness commands already refuse --dangerously-skip-signature
under --ci. The four commands that take --skip-signatures must refuse it too,
before reading any input. All inputs here are local files.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from specora_verify.cli import main

MIRROR = Path(__file__).parent / "fixtures" / "mirror"


def _run(argv: list[str], capsys) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    captured = capsys.readouterr()
    return int(exc.value.code or 0), captured.out + captured.err


COMMANDS = {
    "verify-log": ["verify-log", "--log", "{log}"],
    "verify-external-anchor-chain": ["verify-external-anchor-chain", str(MIRROR / "chain")],
    "mirror verify-latest": [
        "mirror",
        "verify-latest",
        "--offline",
        "--local-github",
        str(MIRROR / "valid-github.json"),
        "--local-s3",
        str(MIRROR / "valid-s3.json"),
    ],
    "mirror verify-anchors": [
        "mirror",
        "verify-anchors",
        "--since",
        "2026-01-01",
        "--offline",
        "--local-github-dir",
        str(MIRROR / "chain"),
        "--local-s3-dir",
        str(MIRROR / "chain"),
    ],
}


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_ci_refuses_skip_signatures(command, tmp_path, capsys):
    log = tmp_path / "log.json"
    log.write_text("[]")
    argv = [a.replace("{log}", str(log)) for a in COMMANDS[command]]
    code, out = _run(["--ci", *argv, "--skip-signatures"], capsys)
    assert code == 3, out
    assert "SKIP_SIGNATURE_IN_CI" in out, out
