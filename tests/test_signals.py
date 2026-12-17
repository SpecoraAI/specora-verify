"""SIGINT, SIGTERM and SIGHUP end a run cleanly, and never contradict what it did.

- During verification or extraction: under ``--format json`` one document,
  verdict ERROR, code INTERRUPTED, exit 3, nothing left on disk; in text the
  last stdout line is ``Verdict: ERROR``. No traceback.
- After the extraction has finished, or while the result is printed: the
  signal is held, the run reports what it did, and exits with that result.
- A second signal during cleanup does not cut the cleanup short.
- A signal the caller set to be ignored (``nohup``) stays ignored.
- A signal while the command line is still loading still gives one result.
- A signal while the command line is parsed gives one result.
- A signal while the result is written: a reader that drains, however
  slowly, gets the whole result and the run's own exit code; a reader that
  takes nothing for STALL_SECONDS makes the run end by the signal.
- A signal after a usage error was printed prints no second result.
- Through the installed entry point, a signal after the result is printed,
  or a second one after an interrupted run printed its result, does not
  change the exit status.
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
REPO = Path(__file__).resolve().parent.parent

# argv: repo, point, signal name, then the command line.
_SCRIPT = """
import os, signal, sys
sys.path.insert(0, sys.argv[1])
point, name, words = sys.argv[2], sys.argv[3], sys.argv[4:]
sys.argv = ["specora-verify", *words]
number = getattr(signal, name)

def send():
    os.kill(os.getpid(), number)

if point == "load":
    class Finder:
        def find_spec(self, fullname, path, target=None):
            if fullname == "specora_verify.cli":
                sys.meta_path.remove(self)
                send()
            return None
    sys.meta_path.insert(0, Finder())
    from specora_verify import _entry
    _entry.run()

from specora_verify import _signals, cli
from specora_verify.validators import bundle, extract
if point == "entry_parse":
    build_parser = cli.build_parser
    def build_and_signal():
        send()  # while the command line is being parsed
        return build_parser()
    cli.build_parser = build_and_signal
elif point in ("entry_bigout", "entry_bigjson"):
    finish_json = cli._finish_json
    size = (8 << 20) if point == "entry_bigout" else (2 << 20)
    def finish_big(*args, **kwargs):
        document, other = finish_json(*args, **kwargs)
        return document + " " * size, other  # far more than a pipe holds
    cli._finish_json = finish_big
elif point == "entry_bigtext":
    finish_text = cli._finish_text
    def finish_text_big(*args, **kwargs):
        return "padding line\\n" * 160_000 + finish_text(*args, **kwargs)  # about 2 MiB
    cli._finish_text = finish_text_big
elif point == "entry_pause":
    import time
    flush_output = _signals._flush_output
    def pause_then_flush():
        time.sleep(0.3)  # as if the process were descheduled before writing out
        flush_output()
    _signals._flush_output = pause_then_flush
elif point == "entry_usage_sig":
    release = _signals.release
    def signal_then_release():
        send()  # after a usage error was printed, before release() starts
        release()
    _signals.release = signal_then_release
elif point == "entry_receipt":
    write_receipt = cli._write_pending_receipt
    def write_and_signal(*args, **kwargs):
        code = write_receipt(*args, **kwargs)
        send()  # right after the receipt is on disk
        return code
    cli._write_pending_receipt = write_and_signal
elif point.startswith("entry"):
    release = _signals.release
    def release_and_signal():
        release()
        send()  # the moment the handlers used to be restored
    _signals.release = release_and_signal
if point in ("scan", "entry_scan_late"):
    scan = bundle.scan_archive
    def scan_and_signal(*args, **kwargs):
        send()
        return scan(*args, **kwargs)
    bundle.scan_archive = scan_and_signal
elif point == "after":
    check_root = extract._NewTree.check_root
    def check_and_signal(self):
        check_root(self)
        send()
    extract._NewTree.check_root = check_and_signal
elif point == "finish":
    for attr in ("_finish_json", "_finish_text"):
        finish = getattr(cli, attr)
        def finish_and_signal(*args, _finish=finish, **kwargs):
            send()
            return _finish(*args, **kwargs)
        setattr(cli, attr, finish_and_signal)
elif point == "double":
    write_fd = extract._write_fd
    calls = [0]
    def write_and_signal(*args):
        calls[0] += 1
        if calls[0] == 2:
            send()
        return write_fd(*args)
    extract._write_fd = write_and_signal
    remove = extract._NewTree._remove
    def remove_and_signal(self, *args):
        send()  # a second signal in the middle of the cleanup
        return remove(self, *args)
    extract._NewTree._remove = remove_and_signal
if point.startswith("entry"):
    from specora_verify import _entry
    _entry.run()
cli.main()
"""


def _run(
    tmp_path: Path, point: str, name: str, *words: str, ignore_hup: bool = False
) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "scripts" / "signal_run.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    bundle = data / "bundle.zip"
    bundle.write_bytes(build(honest_members()))
    argv = [str(bundle) if w == "BUNDLE" else w for w in words]

    def ignore() -> None:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    return subprocess.run(
        [sys.executable, "-I", str(script), str(REPO), point, name, *argv],
        capture_output=True,
        text=True,
        timeout=60,
        preexec_fn=ignore if ignore_hup else None,
    )


_VERIFY = ("bundle", "verify", "BUNDLE", "--allow-unauthenticated")
SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"]


@posix_only
@pytest.mark.parametrize("name", SIGNALS)
def test_json_prints_one_error_document(name, tmp_path):
    proc = _run(tmp_path, "scan", name, "--format", "json", *_VERIFY)
    assert proc.returncode == 3, proc.stderr
    doc = json.loads(proc.stdout)
    assert (doc["verdict"], doc["error"]["code"], doc["exit_code"]) == ("ERROR", "INTERRUPTED", 3)
    assert "Traceback" not in proc.stderr


@posix_only
@pytest.mark.parametrize("name", SIGNALS)
def test_text_ends_with_the_error_verdict(name, tmp_path):
    proc = _run(tmp_path, "scan", name, *_VERIFY)
    assert proc.returncode == 3, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "Verdict: ERROR"
    assert "Interrupted" in proc.stderr
    assert "Traceback" not in proc.stderr


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", SIGNALS)
def test_a_signal_after_extraction_finished_reports_the_extraction(name, fmt, tmp_path):
    target = tmp_path / "out"
    proc = _run(tmp_path, "after", name, "--format", fmt, *_VERIFY, "--extract-to", str(target))
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    if fmt == "json":
        doc = json.loads(proc.stdout)
        assert (doc["verdict"], doc["exit_code"], doc["extracted_to"]) == (
            "VERIFIED_LIMITED", 0, str(target))  # fmt: skip
    else:
        assert proc.stdout.strip().splitlines()[-1].startswith("Verdict: VERIFIED_LIMITED")
    assert (target / "notes.txt").is_file()


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_a_signal_while_the_result_is_printed_is_held(name, fmt, tmp_path):
    proc = _run(tmp_path, "finish", name, "--format", fmt, *_VERIFY)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    if fmt == "json":
        assert json.loads(proc.stdout)["exit_code"] == 0
    else:
        assert proc.stdout.strip().splitlines()[-1].startswith("Verdict: VERIFIED_LIMITED")


@posix_only
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_a_second_signal_does_not_cut_the_cleanup_short(name, tmp_path):
    target = tmp_path / "out"
    proc = _run(tmp_path, "double", name, "--format", "json", *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    doc = json.loads(proc.stdout)
    assert (doc["verdict"], doc["error"]["code"]) == ("ERROR", "INTERRUPTED")
    assert "Traceback" not in proc.stderr
    assert not target.exists()


@posix_only
def test_a_hangup_the_caller_ignores_stays_ignored(tmp_path):
    """As under nohup: SIGHUP inherited as ignored does not stop the run."""
    target = tmp_path / "out"
    proc = _run(tmp_path, "scan", "SIGHUP", "--format", "json", *_VERIFY,
                "--extract-to", str(target), ignore_hup=True)  # fmt: skip
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert json.loads(proc.stdout)["verdict"] == "VERIFIED_LIMITED"
    assert (target / "notes.txt").is_file()


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
def test_a_signal_while_the_command_line_loads_gives_one_result(name, fmt, tmp_path):
    proc = _run(tmp_path, "load", name, "--format", fmt, *_VERIFY)
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    if fmt == "json":
        doc = json.loads(proc.stdout)
        assert (doc["verdict"], doc["error"]["code"], doc["exit_code"]) == (
            "ERROR", "INTERRUPTED", 3)  # fmt: skip
    else:
        assert proc.stdout.strip().splitlines()[-1] == "Verdict: ERROR"


@posix_only
def test_the_previous_handlers_and_mask_are_restored(tmp_path):
    from specora_verify.cli import main

    before = (
        signal.getsignal(signal.SIGTERM),
        signal.getsignal(signal.SIGHUP),
        signal.pthread_sigmask(signal.SIG_BLOCK, set()),
    )
    with pytest.raises(SystemExit):
        main(["--format", "json", "bundle", "verify", str(tmp_path / "missing.zip")])
    after = (
        signal.getsignal(signal.SIGTERM),
        signal.getsignal(signal.SIGHUP),
        signal.pthread_sigmask(signal.SIG_BLOCK, set()),
    )
    assert after == before


def test_the_installed_command_starts_at_the_signal_aware_entry():
    text = (REPO / "pyproject.toml").read_text()
    assert 'specora-verify = "specora_verify._entry:run"' in text
    assert "_entry import run" in (REPO / "specora_verify" / "__main__.py").read_text()


@posix_only
@pytest.mark.parametrize("name", SIGNALS)
def test_a_signal_after_the_result_is_printed_does_not_change_the_status(name, tmp_path):
    target = tmp_path / "out"
    proc = _run(tmp_path, "entry_late", name, "--format", "json", *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert json.loads(proc.stdout)["exit_code"] == 0
    assert (target / "notes.txt").is_file()


@posix_only
@pytest.mark.parametrize("name", SIGNALS)
def test_a_second_signal_after_the_interrupted_result_keeps_exit_3(name, tmp_path):
    target = tmp_path / "out"
    proc = _run(tmp_path, "entry_scan_late", name, "--format", "json", *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    doc = json.loads(proc.stdout)
    assert (doc["verdict"], doc["error"]["code"]) == ("ERROR", "INTERRUPTED")
    assert not target.exists()


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", SIGNALS)
def test_a_signal_while_the_command_line_is_parsed_gives_one_result(name, fmt, tmp_path):
    proc = _run(tmp_path, "entry_parse", name, "--format", fmt, *_VERIFY)
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    if fmt == "json":
        doc = json.loads(proc.stdout)
        assert (doc["verdict"], doc["error"]["code"]) == ("ERROR", "INTERRUPTED")
    else:
        assert proc.stdout.strip().splitlines()[-1] == "Verdict: ERROR"


@posix_only
@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT"])
def test_a_run_whose_output_nobody_reads_still_ends_on_a_signal(name, tmp_path):
    """stdout is a pipe nobody reads, the result is larger than the pipe holds."""
    import time

    script = tmp_path / "scripts" / "signal_run.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(build(honest_members()))
    proc = subprocess.Popen(
        [sys.executable, "-I", str(script), str(REPO), "entry_bigout", name,
         "--format", "json", *_VERIFY[:2], str(bundle), _VERIFY[3]],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        time.sleep(2.0)  # long enough to block writing the result
        assert proc.poll() is None, "the run should be blocked on its output"
        proc.send_signal(getattr(signal, name))
        code = proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        assert proc.stdout is not None
        proc.stdout.close()
    assert code == -getattr(signal, name)


@posix_only
@pytest.mark.parametrize("name", SIGNALS)
def test_a_signal_after_the_receipt_is_written_keeps_the_receipt_verdict(name, tmp_path):
    fixtures = REPO / "tests" / "fixtures" / "mirror"
    receipt = tmp_path / "r.json"
    proc = _run(tmp_path, "entry_receipt", name, "--format", "json", "mirror", "verify-latest",
                "--skip-signatures", "--offline",
                "--local-github", str(fixtures / "valid-github.json"),
                "--local-s3", str(fixtures / "valid-s3.json"), "--quorum", "2",
                "--emit-receipt", str(receipt))  # fmt: skip
    written = json.loads(receipt.read_text())
    doc = json.loads(proc.stdout)
    assert "INTERRUPTED" not in proc.stdout, proc.stdout
    # The opt-in flag makes VERIFIED_LIMITED exit 0 (docs/api.md).
    assert (doc["verdict"], doc["exit_code"], proc.returncode) == ("VERIFIED_LIMITED", 0, 0)
    assert written["verdict"] == doc["verdict"]


# A signal while the result is written: a reader that drains gets all of it
# and the run's own exit code; a reader that takes nothing for
# STALL_SECONDS after the signal makes the run end by the signal.


def _start(tmp_path, point, name_words, members=None, prefill=False, reader="none"):
    import threading

    script = tmp_path / "scripts" / "signal_run.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(build(members or honest_members()))
    point_name, words = name_words[0], name_words[1:]
    argv = [str(bundle) if w == "BUNDLE" else w for w in words]
    read_end, write_end = os.pipe()
    filled = 0
    if prefill:  # someone else already filled the pipe
        os.set_blocking(write_end, False)
        try:
            while True:
                filled += os.write(write_end, b"P" * 4096)
        except BlockingIOError:
            pass
        os.set_blocking(write_end, True)
    proc = subprocess.Popen(
        [sys.executable, "-I", str(script), str(REPO), point, point_name, *argv],
        stdout=write_end,
        stderr=subprocess.DEVNULL,
    )
    os.close(write_end)
    got = bytearray()

    def read_all(chunk, pause, start_after):
        import time

        time.sleep(start_after)
        while True:
            data = os.read(read_end, chunk)
            if not data:
                return
            got.extend(data)
            time.sleep(pause)

    thread = None
    if reader == "slow":
        thread = threading.Thread(target=read_all, args=(16384, 0.005, 0.0), daemon=True)
    elif reader == "late":
        thread = threading.Thread(target=read_all, args=(65536, 0.0, 1.2), daemon=True)
    if thread is not None:
        thread.start()
    return proc, read_end, thread, got, filled


def _signal_during_output(tmp_path, point, name, fmt, members=None, prefill=False, reader="none"):
    import time

    words = [name] + (["--format", "json"] if fmt == "json" else []) + list(_VERIFY)
    proc, read_end, thread, got, filled = _start(tmp_path, point, words, members, prefill, reader)
    try:
        time.sleep(0.4)
        alive = proc.poll() is None
        proc.send_signal(getattr(signal, name))
        started = time.monotonic()
        code = proc.wait(timeout=20)
        waited = time.monotonic() - started
        if thread is not None:
            thread.join(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(read_end)
    return alive, code, waited, bytes(got[filled:])


def _assert_complete(fmt, code, output):
    text = output.decode()
    if fmt == "json":
        doc = json.loads(text)
        assert doc["exit_code"] == code, (doc["verdict"], code)
        return doc["verdict"]
    last = text.strip().splitlines()[-1]
    assert last.startswith("Verdict: "), last[:80]
    return last


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_a_slow_reader_gets_a_large_result_whole_despite_a_signal(fmt, tmp_path):
    point = "entry_bigjson" if fmt == "json" else "entry_bigtext"
    alive, code, _, output = _signal_during_output(tmp_path, point, "SIGTERM", fmt, reader="slow")
    assert alive, "the signal must arrive while the result is written"
    assert code == 0
    assert "VERIFIED_LIMITED" in _assert_complete(fmt, code, output)


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT"])
def test_a_reader_that_starts_late_gets_a_small_result_whole(name, fmt, tmp_path):
    """The pipe is full when the result is written; the reader drains it after the signal."""
    alive, code, _, output = _signal_during_output(
        tmp_path, "entry_plain", name, fmt, prefill=True, reader="late"
    )
    assert alive
    assert code == 0
    assert "VERIFIED_LIMITED" in _assert_complete(fmt, code, output)


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_a_failed_result_keeps_its_exit_code_when_writing_is_delayed(fmt, tmp_path):
    """FAILED stays exit 2, never 1, with a pause before the final write-out."""
    from tests.zipbuild import Member, manifest

    members = [Member("manifest.json", manifest({"notes.txt": b"listed"})),
               Member("notes.txt", b"changed")]  # fmt: skip
    alive, code, _, output = _signal_during_output(
        tmp_path, "entry_pause", "SIGTERM", fmt, members=members, prefill=True, reader="late"
    )
    assert alive
    assert code == 2
    assert "FAILED" in _assert_complete(fmt, code, output)


@posix_only
@pytest.mark.parametrize(("fmt", "size"), [("json", "small"), ("text", "small"),
                                            ("json", "large"), ("text", "large")])  # fmt: skip
@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT"])
def test_with_no_reader_the_run_ends_by_the_signal(name, fmt, size, tmp_path):
    from specora_verify._signals import STALL_SECONDS

    if size == "small":
        point, prefill = "entry_plain", True
    else:
        point, prefill = ("entry_bigjson" if fmt == "json" else "entry_bigtext"), False
    alive, code, waited, _ = _signal_during_output(
        tmp_path, point, name, fmt, prefill=prefill, reader="none"
    )
    assert alive
    assert code == -getattr(signal, name)
    assert waited < STALL_SECONDS + 5


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_a_signal_after_a_usage_error_prints_no_second_result(fmt, tmp_path):
    args = ["--format", "json"] if fmt == "json" else []
    proc = _run(tmp_path, "entry_usage_sig", "SIGTERM", *args, "bundle", "verify", "--bogus")
    assert proc.returncode == 3
    assert "Traceback" not in proc.stderr
    if fmt == "json":
        doc = json.loads(proc.stdout)  # exactly one document
        assert doc["error"]["code"] == "USAGE_ERROR"
    else:
        assert proc.stdout.count("Verdict:") == 1
