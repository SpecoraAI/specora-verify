"""SIGINT, SIGTERM and SIGHUP during a verification end the run cleanly.

Under ``--format json`` the run prints one JSON document, verdict ERROR,
code INTERRUPTED, exit 3; in text the last stdout line is ``Verdict: ERROR``.
No traceback either way.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tests.zipbuild import build, honest_members

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX signals")

_SCRIPT = """
import os, signal, sys
sys.path.insert(0, sys.argv[1])
from specora_verify import cli
from specora_verify.validators import bundle
scan = bundle.scan_archive
def signalled(*args, **kwargs):
    os.kill(os.getpid(), getattr(signal, sys.argv[3]))
    return scan(*args, **kwargs)
bundle.scan_archive = signalled
cli.main([*sys.argv[4:], "bundle", "verify", sys.argv[2], "--allow-unauthenticated"])
"""


def _run(tmp_path: Path, name: str, *options: str) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "scripts" / "signal_verify.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    bundle = data / "bundle.zip"
    bundle.write_bytes(build(honest_members()))
    repo = Path(__file__).resolve().parent.parent
    return subprocess.run(
        [sys.executable, "-I", str(script), str(repo), str(bundle), name, *options],
        capture_output=True,
        text=True,
        timeout=60,
    )


@posix_only
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_json_prints_one_error_document(name, tmp_path):
    proc = _run(tmp_path, name, "--format", "json")
    assert proc.returncode == 3, proc.stderr
    doc = json.loads(proc.stdout)
    assert (doc["verdict"], doc["error"]["code"], doc["exit_code"]) == ("ERROR", "INTERRUPTED", 3)
    assert "Traceback" not in proc.stderr


@posix_only
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_text_ends_with_the_error_verdict(name, tmp_path):
    proc = _run(tmp_path, name)
    assert proc.returncode == 3, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "Verdict: ERROR"
    assert "Interrupted" in proc.stderr
    assert "Traceback" not in proc.stderr


@posix_only
def test_the_previous_handlers_are_restored(tmp_path):
    from specora_verify.cli import main

    before = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP)
    with pytest.raises(SystemExit):
        main(["--format", "json", "bundle", "verify", str(tmp_path / "missing.zip")])
    assert (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP)) == before
