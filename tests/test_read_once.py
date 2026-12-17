"""A pinned key or registry file is read once: the pin and the check use the same bytes.

Each test serves the key or registry through a named pipe that returns
different content on each open, the way a pipe, a FIFO or a file being
rewritten can. The pin names the genuine file; the input is signed by
another key. Whichever file is served first, the run must read the pipe
exactly once and must never report VERIFIED. A structural test keeps every
key and registry read in cli.py going through one helper.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519 as ed  # noqa: E402

from specora_verify.cli import main  # noqa: E402
from specora_verify.fingerprint import compute_key_fingerprint  # noqa: E402
from tests import test_json_sweep as sweep  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs named pipes")

CLI = Path(__file__).parent.parent / "specora_verify" / "cli.py"
ANTHROPIC = Path(__file__).parent / "fixtures" / "anthropic"


class Pipe:
    """A named pipe that serves one payload per open, in order."""

    def __init__(self, path: Path, payloads: list[bytes]) -> None:
        os.mkfifo(path)
        self.path = path
        self.payloads = payloads
        self.opened = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        for payload in self.payloads:
            try:
                with open(self.path, "wb") as out:  # returns once a reader opens the pipe
                    self.opened += 1
                    out.write(payload)
            except BrokenPipeError:
                pass  # finish() opened and closed the pipe to release this thread
            self._wait_until_no_reader()

    def _wait_until_no_reader(self) -> None:
        """Opening a pipe to write succeeds while any reader still has it open,
        so the next payload waits until this open has been closed."""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError:  # no reader has the pipe open
                return
            os.close(fd)
            time.sleep(0.001)

    def finish(self) -> int:
        """How many times the run opened the pipe; then release the serving thread."""
        opened = self.opened
        while self.thread.is_alive():
            fd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                self.thread.join(0.05)
                while os.read(fd, 65536):
                    pass
            except BlockingIOError:
                pass
            finally:
                os.close(fd)
            self.thread.join(0.05)
        return opened


def _run(argv: list[str], capsys) -> tuple[int, dict]:
    with pytest.raises(SystemExit) as exc:
        main(["--format", "json", *argv])
    out = capsys.readouterr().out
    return int(exc.value.code or 0), json.loads(out)


def _attack(argv: list[str], pipe_path: Path, payloads: list[bytes], capsys) -> None:
    pipe = Pipe(pipe_path, payloads)
    try:
        code, doc = _run(argv, capsys)
    finally:
        opened = pipe.finish()
    assert opened == 1, f"the pipe was opened {opened} times: {argv}"
    assert doc.get("verdict") != "VERIFIED" and code != 0, (argv, doc)


def _pinned_key_cases(world: sweep.World) -> list[list[str]]:
    """The command lines that reach VERIFIED with world's key pinned."""
    groups = [
        sweep._certify_verify,
        sweep._verify_log,
        sweep._external_anchor,
        sweep._external_anchor_chain,
        sweep._mirror_latest,
        sweep._mirror_anchors,
    ]
    cases: list[list[str]] = []
    for build in groups:
        cases += [argv for argv, want in build(world) if want == sweep.V]
    for group in sweep._registry(world):
        cases += [argv for argv, want in group if want == sweep.V]
    return [argv for argv in cases if "--expect-fingerprint" in argv and str(world.pem) in argv]


@pytest.mark.parametrize("genuine_first", [True, False], ids=["genuine-first", "forged-first"])
def test_a_key_that_changes_between_opens_never_verifies(genuine_first, tmp_path, capsys):
    for name in ("genuine", "attacker"):
        (tmp_path / name).mkdir()
    genuine, attacker = sweep.World(tmp_path / "genuine"), sweep.World(tmp_path / "attacker")
    cases = _pinned_key_cases(attacker)
    commands = {argv[0] if argv[0].startswith("verify") else " ".join(argv[:2]) for argv in cases}
    assert commands >= {"verify-log", "verify-external-anchor", "verify-external-anchor-chain",
                        "certify verify", "mirror verify-latest", "mirror verify-anchors",
                        "registry verify", "registry verify-chain"}, commands  # fmt: skip
    payloads = [genuine.pem.read_bytes(), attacker.pem.read_bytes()]
    if not genuine_first:
        payloads.reverse()
    for n, argv in enumerate(cases):
        pipe = tmp_path / f"key-{n}.pipe"
        forged = [str(pipe) if a == str(attacker.pem) else a for a in argv]
        forged[forged.index("--expect-fingerprint") + 1] = genuine.fingerprint
        _attack(forged, pipe, list(payloads), capsys)


@pytest.mark.parametrize("genuine_first", [True, False], ids=["genuine-first", "forged-first"])
def test_a_registry_that_changes_between_opens_never_verifies(genuine_first, tmp_path, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    genuine_single, genuine_network = sweep._witnesses(sweep.World(tmp_path / "a"))
    forged_single, forged_network = sweep._witnesses(sweep.World(tmp_path / "b"))
    genuine_reg = Path(genuine_single[0][0][genuine_single[0][0].index("--registry") + 1])
    pin = hashlib.sha256(genuine_reg.read_bytes()).hexdigest()
    cases = [argv for argv, want in forged_single + forged_network
             if want == sweep.V and "--expect-registry-sha256" in argv]  # fmt: skip
    assert {argv[1] for argv in cases} == {"verify", "verify-network"}
    for n, argv in enumerate(cases):
        forged_reg = Path(argv[argv.index("--registry") + 1])
        payloads = [genuine_reg.read_bytes(), forged_reg.read_bytes()]
        if not genuine_first:
            payloads.reverse()
        pipe = tmp_path / f"reg-{n}.pipe"
        forged = list(argv)
        forged[forged.index("--registry") + 1] = str(pipe)
        forged[forged.index("--expect-registry-sha256") + 1] = pin
        _attack(forged, pipe, payloads, capsys)


def test_a_registry_given_as_a_pipe_verifies_with_the_right_pin(tmp_path, capsys):
    """`--registry <(cat reg.json)`: the pipe holds the registry once, then nothing."""
    single, _ = sweep._witnesses(sweep.World(tmp_path))
    argv = next(a for a, want in single if want == sweep.V)
    reg = Path(argv[argv.index("--registry") + 1])
    pipe_path = tmp_path / "reg.pipe"
    pipe = Pipe(pipe_path, [reg.read_bytes(), b""])
    try:
        code, doc = _run([str(pipe_path) if a == str(reg) else a for a in argv], capsys)
    finally:
        opened = pipe.finish()
    assert (opened, code, doc["verdict"]) == (1, 0, "VERIFIED"), doc


def _hex_key(path: Path, key: ed.Ed25519PrivateKey) -> bytes:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    path.write_text(raw.hex() + "\n")
    return raw


@pytest.mark.parametrize("command", ["read", "run"])
@pytest.mark.parametrize("genuine_first", [True, False], ids=["genuine-first", "forged-first"])
def test_an_upstream_key_that_changes_between_opens_is_read_once(
    command, genuine_first, tmp_path, capsys
):
    """read and run: the export is signed by the fixture key; the pin names another key."""
    genuine_raw = _hex_key(tmp_path / "genuine.hex", ed.Ed25519PrivateKey.generate())
    signer_key = (ANTHROPIC / "keys" / "public.hex").read_bytes()
    payloads = [(tmp_path / "genuine.hex").read_bytes(), signer_key]
    if not genuine_first:
        payloads.reverse()
    pipe = tmp_path / "key.pipe"
    tail = ["--public-key", str(pipe), "--expect-fingerprint",
            compute_key_fingerprint(genuine_raw)]  # fmt: skip
    export = str(ANTHROPIC / "minimal-valid.jsonl")
    if command == "read":
        argv = ["read", "anthropic", "--input", export, "--key-id", "k",
                "--out", str(tmp_path / "bundle.json"), *tail]  # fmt: skip
    else:
        private = tmp_path / "signing.key"
        private.write_text(
            ed.Ed25519PrivateKey.generate()
            .private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
            .hex()
        )  # fmt: skip
        argv = ["run", "--provider", "anthropic", "--input", export, "--key-id", "k",
                "--private-key", str(private), "--out", str(tmp_path / "out"), *tail]  # fmt: skip
    p = Pipe(pipe, payloads)
    try:
        with pytest.raises(SystemExit) as exc:
            main(argv)
    finally:
        opened = p.finish()
    capsys.readouterr()
    assert opened == 1
    assert exc.value.code != 0


def test_an_empty_key_file_is_a_usage_error(tmp_path, capsys):
    world = sweep.World(tmp_path)
    empty = tmp_path / "empty.pem"
    empty.write_text("\n")
    argv = [a if a != str(world.pem) else str(empty) for a in _pinned_key_cases(world)[0]]
    code, doc = _run(argv, capsys)
    assert (code, doc["verdict"], doc["error"]["code"]) == (3, "ERROR", "USAGE_ERROR"), doc


# --- structure ------------------------------------------------------------

_KEY_WORDS = ("public_key", "registry", "issuer_key")


def test_every_key_and_registry_read_in_the_cli_goes_through_one_helper():
    """No second read of a key or registry file can come back into cli.py unnoticed.

    Reading a key or registry file is allowed only in _read_input_once, which
    returns the one copy of the bytes a run uses. Library calls take those
    bytes (public_key_data=, load_witness_registry_data) instead of a path
    they would read again.
    """
    tree = ast.parse(CLI.read_text())
    problems = []
    for func in ast.walk(tree):
        if not isinstance(func, ast.FunctionDef) or func.name == "_read_input_once":
            continue
        for node in ast.walk(func):
            if not isinstance(node, ast.Call):
                continue
            text = ast.unparse(node)
            name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else getattr(node.func, "id", "")
            )
            target = ast.unparse(node.func.value) if isinstance(node.func, ast.Attribute) else ""
            args = " ".join(ast.unparse(a) for a in node.args)
            if name in ("read_bytes", "read_text", "open") and any(
                w in target + args for w in _KEY_WORDS
            ):
                problems.append(f"{func.name}: {text}")
            if name == "load_witness_registry":
                problems.append(f"{func.name}: {text} (use load_witness_registry_data)")
            keywords = {k.arg for k in node.keywords}
            if "public_key_path" in keywords and "public_key_data" not in keywords:
                problems.append(f"{func.name}: {text} (pass public_key_data)")
    assert not problems, "\n".join(problems)


def test_every_key_and_registry_option_refuses_an_empty_value():
    source = CLI.read_text()
    declared = re.findall(r'"--(public-key|registry|issuer-key-file)",\n\s+type=(\w+),', source)
    assert len(declared) >= 20
    assert {kind for _, kind in declared} == {"_input_path"}, declared
