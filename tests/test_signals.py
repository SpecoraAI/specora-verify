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
- A signal while the result is written is held: the reader gets the whole
  result, however slowly it reads, and the run's own exit code. A second
  signal ends the run by that signal, so a reader that never reads cannot
  trap it.
- A closed output never changes the exit code and prints no traceback.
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
if "HOLD_MARK" in os.environ:
    hold = _signals.hold
    def hold_and_mark():
        hold()
        open(os.environ["HOLD_MARK"], "w").close()  # a first signal is held from now on
    _signals.hold = hold_and_mark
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
elif point == "entry_plain":
    pass
elif point == "entry_no_preview_line":
    from specora_verify import readers
    readers.is_preview_reader = lambda name: False  # nothing on stderr before the summary
elif point == "entry_pause":
    import time
    release_now = _signals.release
    def pause_then_release():
        open(os.environ["SIGNAL_MARK"], "w").close()
        time.sleep(0.3)  # as if the process were descheduled before writing out
        release_now()
    _signals.release = pause_then_release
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
elif point == "entry_slow_parse":
    import argparse
    import time
    parse_args = argparse.ArgumentParser.parse_args
    def slow_parse(self, *args, **kwargs):
        open(os.environ["SIGNAL_MARK"], "w").close()
        time.sleep(3.0)  # a slow machine: the parse window held open
        return parse_args(self, *args, **kwargs)
    argparse.ArgumentParser.parse_args = slow_parse
elif point == "entry_slow_cleanup":
    import time
    write_fd = extract._write_fd
    calls = [0]
    def write_and_signal(*args):
        calls[0] += 1
        if calls[0] == 2:
            send()  # the first signal, during the extraction
        return write_fd(*args)
    extract._write_fd = write_and_signal
    remove_created = extract._NewTree.remove_created
    def slow_cleanup(self):
        open(os.environ["SIGNAL_MARK"], "w").close()
        time.sleep(1.5)  # a slow file system: the cleanup window held open
        return remove_created(self)
    extract._NewTree.remove_created = slow_cleanup
elif point == "entry_mask_race":
    real_mask = signal.pthread_sigmask
    blocks = [0]
    def mask_then_signal(how, mask):
        old = real_mask(how, mask)
        if how == signal.SIG_BLOCK and set(mask) == _signals._numbers():
            blocks[0] += 1
            if blocks[0] == 2:
                open(os.environ["SIGNAL_MARK"], "w").close()
                # A SIGTERM that reached the process just before the mask
                # took effect: Python runs the handler right after this call.
                _signals._on_signal(signal.SIGTERM, None)
        return old
    signal.pthread_sigmask = mask_then_signal
elif point == "entry_two_at_once":
    write_fd = extract._write_fd
    calls = [0]
    def write_and_signal_twice(*args):
        calls[0] += 1
        if calls[0] == 2:
            # Two different signals that reach the process together, as from
            # a service manager that sends both at once.
            both = {signal.SIGTERM, signal.SIGINT}
            signal.pthread_sigmask(signal.SIG_BLOCK, both)
            os.kill(os.getpid(), signal.SIGTERM)
            os.kill(os.getpid(), signal.SIGINT)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, both)
        return write_fd(*args)
    extract._write_fd = write_and_signal_twice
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
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_second_signal_during_cleanup_ends_the_run_once_the_cleanup_is_done(name, tmp_path):
    """The cleanup is one blocked section: it finishes, then the second signal ends the run."""
    target = tmp_path / "out"
    proc = _run(tmp_path, "double", name, "--format", "json", *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode == -getattr(signal, name), (proc.stdout, proc.stderr)
    assert proc.stdout == ""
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
def test_a_second_signal_after_the_interrupted_result_ends_the_run_by_it(name, tmp_path):
    """The INTERRUPTED result is already whole; the second signal still ends the run."""
    target = tmp_path / "out"
    proc = _run(tmp_path, "entry_scan_late", name, "--format", "json", *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode == -getattr(signal, name), (proc.stdout, proc.stderr)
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


# A signal while the result is written: held, so the reader gets the whole
# result and the run's own exit code; a second signal ends the run by it.


def _failed_members():
    from tests.zipbuild import Member, manifest

    return [Member("manifest.json", manifest({"notes.txt": b"listed"})),
            Member("notes.txt", b"changed")]  # fmt: skip


def _fill(fd):
    """Fill a pipe to capacity, as another writer would; return the byte count."""
    os.set_blocking(fd, False)
    filled = 0
    try:
        while True:
            filled += os.write(fd, b"P" * 4096)
    except BlockingIOError:
        pass
    os.set_blocking(fd, True)
    return filled


class _Run:
    """The command through the entry point, stdout (and optionally stderr) on test pipes."""

    def __init__(self, tmp_path, point, argv, members=None, prefill=False, reader=None,
                 closed=False, err_full=False, data=None, nonblocking=False):  # fmt: skip
        import threading

        script = tmp_path / "scripts" / "signal_run.py"
        script.parent.mkdir(exist_ok=True)
        script.write_text(_SCRIPT)
        bundle = tmp_path / "bundle.zip"
        bundle.write_bytes(build(members or honest_members()))
        words = [str(bundle) if w == "BUNDLE" else (str(data) if w == "DATA" else w)
                 for w in argv]  # fmt: skip
        self.read_end, self.write_end = os.pipe()
        self.filled = _fill(self.write_end) if prefill else 0
        if nonblocking:
            os.set_blocking(self.write_end, False)  # as a parent tool may leave it
        if closed:
            os.close(self.read_end)
            self.read_end = None
        err_read = None
        if err_full:
            err_read, err_write = os.pipe()
            _fill(err_write)
            stderr = err_write
        else:
            stderr = subprocess.PIPE
        self.hold_mark = tmp_path / "hold-mark"
        self.proc = subprocess.Popen(
            [sys.executable, "-I", str(script), str(REPO), point, "SIGTERM", *words],
            stdout=self.write_end,
            stderr=stderr,
            env={**os.environ, "HOLD_MARK": str(self.hold_mark)},
        )
        self.err_read = err_read
        if err_full:
            os.close(stderr)
        self.got = bytearray()
        self.thread = None
        if reader is not None and self.read_end is not None:
            self.thread = threading.Thread(target=self._read, args=reader, daemon=True)
            self.thread.start()

    def _read(self, chunk, pause):
        import time

        while True:
            exited = self.proc.poll() is not None
            data = os.read(self.read_end, 1 << 20 if exited else chunk)
            if not data:
                return
            self.got.extend(data)
            if not exited:
                time.sleep(pause)

    def signal(self, name):
        self.proc.send_signal(getattr(signal, name))

    def finish(self, timeout=60):
        os.close(self.write_end)
        try:
            code = self.proc.wait(timeout=timeout)
            err = self.proc.stderr.read() if self.proc.stderr else b""
            if self.thread is not None:
                self.thread.join(timeout=timeout)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            for fd in (self.read_end, self.err_read):
                if fd is not None:
                    os.close(fd)
        return code, bytes(self.got[self.filled :]), err.decode(errors="replace")


def _complete(fmt, code, output):
    text = output.decode()
    if fmt == "json":
        doc = json.loads(text)
        assert doc["exit_code"] == code, (doc["verdict"], code)
        return doc["verdict"]
    last = text.strip().splitlines()[-1]
    assert last.startswith("Verdict: "), last[:80]
    return last


def _fmt(fmt):
    return ["--format", "json"] if fmt == "json" else []


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("speed", ["4KiB-per-5ms", "100B-per-s"])
def test_a_slow_reader_gets_the_whole_result_despite_a_signal(speed, fmt, tmp_path):
    import time

    if speed == "4KiB-per-5ms":  # about 2 MiB of result
        point, prefill, reader = (
            ("entry_bigjson" if fmt == "json" else "entry_bigtext"),
            False,
            (4096, 0.005),
        )
    else:  # the pipe is full when the small result is written
        point, prefill, reader = "entry_plain", True, (100, 1.0)
    run = _Run(tmp_path, point, [*_fmt(fmt), *_VERIFY], prefill=prefill, reader=reader)
    _wait_for(run.hold_mark)  # a signal before the result is decided ends the run with ERROR
    time.sleep(0.3)
    assert run.proc.poll() is None, "the signal must arrive while the result is written"
    run.signal("SIGTERM")
    code, output, err = run.finish(timeout=120)
    assert code == 0, err
    assert "VERIFIED_LIMITED" in _complete(fmt, code, output)
    assert "Traceback" not in err


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_a_failed_result_keeps_its_exit_code_when_writing_is_delayed(fmt, tmp_path, monkeypatch):
    mark = tmp_path / "mark"
    monkeypatch.setenv("SIGNAL_MARK", str(mark))
    run = _Run(tmp_path, "entry_pause", [*_fmt(fmt), *_VERIFY], members=_failed_members(),
               prefill=True, reader=(65536, 0.0))  # fmt: skip
    _wait_for(mark)  # the result is decided; a signal before that ends the run with ERROR
    run.signal("SIGTERM")
    code, output, _ = run.finish()
    assert code == 2
    assert "FAILED" in _complete(fmt, code, output)


@posix_only
@pytest.mark.parametrize(("fmt", "size"), [("json", "small"), ("text", "small"),
                                            ("json", "large"), ("text", "large")])  # fmt: skip
@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT"])
def test_with_no_reader_one_signal_waits_and_a_second_ends_the_run(name, fmt, size, tmp_path):
    import time

    if size == "small":
        point, prefill = "entry_plain", True
    else:
        point, prefill = ("entry_bigjson" if fmt == "json" else "entry_bigtext"), False
    run = _Run(tmp_path, point, [*_fmt(fmt), *_VERIFY], prefill=prefill)
    _wait_for(run.hold_mark)  # a signal before the result is decided ends the run with ERROR
    time.sleep(0.3)
    run.signal(name)
    time.sleep(1.5)
    assert run.proc.poll() is None, "one signal is held while the result waits for a reader"
    run.signal(name)
    started = time.monotonic()
    code, _, _ = run.finish(timeout=20)
    assert code == -getattr(signal, name)
    assert time.monotonic() - started < 5


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_an_interrupted_run_with_no_reader_ends_on_the_second_signal(fmt, tmp_path):
    """The first signal stops the run; the INTERRUPTED result then waits; the second ends it."""
    import time

    run = _Run(tmp_path, "entry_scan_late", [*_fmt(fmt), *_VERIFY], prefill=True)
    time.sleep(1.0)
    assert run.proc.poll() is None
    run.signal("SIGTERM")  # the scan point already sent the first one
    code, _, _ = run.finish(timeout=20)
    assert code == -signal.SIGTERM


@posix_only
@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize(("fmt", "size"), [("json", "small"), ("text", "small"),
                                            ("json", "large"), ("text", "large")])  # fmt: skip
def test_a_closed_output_keeps_the_exit_code_and_prints_no_traceback(fmt, size, ci, tmp_path):
    point = (
        "entry_plain"
        if size == "small"
        else ("entry_bigjson" if fmt == "json" else "entry_bigtext")
    )
    argv = (["--ci"] if ci else []) + [*_fmt(fmt), *_VERIFY]
    run = _Run(tmp_path, point, argv, members=_failed_members(), closed=True)
    code, _, err = run.finish()
    assert code == 2, err
    assert "Traceback" not in err
    assert "BrokenPipe" not in err


@posix_only
def test_a_closed_stdout_and_a_full_stderr_still_exit_with_the_result(tmp_path):
    run = _Run(tmp_path, "entry_bigjson", ["--format", "json", *_VERIFY],
               members=_failed_members(), closed=True, err_full=True)  # fmt: skip
    code, _, _ = run.finish(timeout=20)
    assert code == 2


@posix_only
def test_a_full_stderr_waits_and_a_second_signal_ends_the_run(tmp_path):
    import time

    run = _Run(tmp_path, "entry_plain", ["bundle", "verify", "--bogus"], reader=(65536, 0.0),
               err_full=True)  # fmt: skip
    time.sleep(1.0)
    run.signal("SIGTERM")
    time.sleep(1.0)
    assert run.proc.poll() is None, "a usage error waits for its stderr reader"
    run.signal("SIGTERM")
    code, _, _ = run.finish(timeout=20)
    assert code == -signal.SIGTERM


@posix_only
def test_another_writer_on_the_same_pipe_is_unaffected(tmp_path):
    """The run never changes the pipe's blocking mode, which other writers share."""
    import threading
    import time

    run = _Run(tmp_path, "entry_bigjson", ["--format", "json", *_VERIFY], reader=(4096, 0.005))
    errors = []
    stop = threading.Event()

    def sibling():
        while not stop.is_set():
            try:
                os.write(run.write_end, b"S" * 4096)
            except BlockingIOError:
                errors.append("BlockingIOError")
            time.sleep(0.02)

    thread = threading.Thread(target=sibling, daemon=True)
    thread.start()
    time.sleep(1.0)
    run.signal("SIGTERM")
    blocking_seen = []
    while run.proc.poll() is None:
        blocking_seen.append(os.get_blocking(run.write_end))
        time.sleep(0.05)
    stop.set()
    thread.join(timeout=5)
    blocking_seen.append(os.get_blocking(run.write_end))
    run.finish()
    assert errors == []
    assert all(blocking_seen)


@posix_only
def test_a_command_without_a_verdict_is_not_cut_once_output_has_started(tmp_path):
    import time

    data = tmp_path / "big.json"
    data.write_text(json.dumps({f"k{i:07d}": "v" * 20 for i in range(80_000)}))
    run = _Run(tmp_path, "entry_plain", ["canonicalize", "DATA"], reader=(4096, 0.005), data=data)
    end = time.monotonic() + 20
    while not run.got:  # a signal before the first output ends the run with ERROR
        assert time.monotonic() < end, "the run never wrote any output"
        time.sleep(0.01)
    assert run.proc.poll() is None
    run.signal("SIGTERM")
    code, output, err = run.finish()
    assert code == 0, err
    assert json.loads(output.decode()) == json.loads(data.read_text())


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


def _wait_for(mark, timeout=20.0):
    import time

    end = time.monotonic() + timeout
    while not mark.exists():
        assert time.monotonic() < end, "the run never reached the injected delay"
        time.sleep(0.01)


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize(("first", "second"), [("SIGTERM", "SIGTERM"), ("SIGINT", "SIGINT"),
                                               ("SIGHUP", "SIGHUP"), ("SIGINT", "SIGTERM"),
                                               ("SIGHUP", "SIGINT")])  # fmt: skip
def test_a_second_signal_while_the_command_line_is_parsed_ends_the_run(
    first, second, fmt, tmp_path, monkeypatch
):
    """stdout full and unread: the INTERRUPTED result waits, the second signal ends the run."""
    import time

    mark = tmp_path / "mark"
    monkeypatch.setenv("SIGNAL_MARK", str(mark))
    run = _Run(tmp_path, "entry_slow_parse", [*_fmt(fmt), *_VERIFY], prefill=True)
    _wait_for(mark)
    run.signal(first)
    time.sleep(1.0)
    assert run.proc.poll() is None, "the INTERRUPTED result waits for a reader"
    run.signal(second)
    started = time.monotonic()
    code, _, _ = run.finish(timeout=20)
    assert code == -getattr(signal, second)
    assert time.monotonic() - started < 5


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize(("first", "second"), [("SIGTERM", "SIGINT"), ("SIGINT", "SIGHUP"),
                                               ("SIGHUP", "SIGTERM")])  # fmt: skip
def test_two_different_signals_within_a_millisecond_end_the_run(
    first, second, fmt, tmp_path, monkeypatch
):
    mark = tmp_path / "mark"
    monkeypatch.setenv("SIGNAL_MARK", str(mark))
    run = _Run(tmp_path, "entry_slow_parse", [*_fmt(fmt), *_VERIFY], prefill=True)
    _wait_for(mark)
    os.kill(run.proc.pid, getattr(signal, first))
    os.kill(run.proc.pid, getattr(signal, second))
    code, _, _ = run.finish(timeout=20)
    assert code in (-getattr(signal, first), -getattr(signal, second))


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("second", ["SIGTERM", "SIGINT", "SIGHUP"])
def test_a_second_signal_during_extraction_cleanup_ends_the_run(second, fmt, tmp_path, monkeypatch):
    """The cleanup finishes (one blocked section), then the second signal ends the run."""
    import time

    mark = tmp_path / "mark"
    target = tmp_path / "out"
    monkeypatch.setenv("SIGNAL_MARK", str(mark))
    run = _Run(tmp_path, "entry_slow_cleanup", [*_fmt(fmt), *_VERIFY, "--extract-to",
               str(target)], prefill=True)  # fmt: skip
    _wait_for(mark)
    time.sleep(0.2)
    run.signal(second)
    started = time.monotonic()
    code, output, _ = run.finish(timeout=20)
    assert code == -getattr(signal, second)
    assert time.monotonic() - started < 5
    assert output == b""
    assert not target.exists()


@posix_only
@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_an_inherited_non_blocking_stdout_gets_the_whole_result(fmt, ci, tmp_path):
    """The run waits for the pipe instead of failing, and leaves its mode as it found it."""
    point = "entry_bigjson" if fmt == "json" else "entry_bigtext"
    argv = (["--ci"] if ci else []) + [*_fmt(fmt), *_VERIFY]
    run = _Run(tmp_path, point, argv, members=_failed_members(), reader=(65536, 0.005),
               nonblocking=True)  # fmt: skip
    run.proc.wait(timeout=120)
    assert not os.get_blocking(run.write_end), "the descriptor's mode was changed"
    code, output, err = run.finish(timeout=120)
    assert code == 2, err[-500:]
    assert "Traceback" not in err
    assert "FAILED" in _complete(fmt, code, output)


@posix_only
@pytest.mark.parametrize("ci", [False, True])
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("both", [False, True])
def test_a_terminal_that_goes_away_keeps_the_exit_code(fmt, ci, both, tmp_path):
    """Writes to a closed terminal fail with EIO: discarded, no traceback, the result's code."""
    import pty
    import time

    script = tmp_path / "scripts" / "signal_run.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(build(_failed_members()))
    words = (["--ci"] if ci else []) + [*_fmt(fmt), *_VERIFY[:2], str(bundle), _VERIFY[3]]
    point = "entry_bigjson" if fmt == "json" else "entry_bigtext"
    primary, secondary = pty.openpty()
    err_log = tmp_path / "stderr.txt"
    with open(err_log, "wb") as err_file:
        proc = subprocess.Popen(
            [sys.executable, "-I", str(script), str(REPO), point, "SIGTERM", *words],
            stdin=subprocess.DEVNULL,
            stdout=secondary,
            stderr=secondary if both else err_file,
        )
    os.close(secondary)
    time.sleep(0.8)  # the terminal is full and nobody reads it
    os.close(primary)  # the window is closed
    try:
        code = proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert code == 2
    assert "Traceback" not in err_log.read_text(errors="replace")


@posix_only
@pytest.mark.parametrize(
    "case", ["receipt-text", "receipt-json", "read-stdout", "read-out", "read-out-json"]
)
def test_a_command_that_wrote_its_result_does_not_report_interrupted(case, tmp_path):
    """stderr is full when the summary is printed; one signal then is held, not reported."""
    import threading
    import time

    out = tmp_path / "result.json"
    if case.startswith("receipt"):
        artifact = tmp_path / "artifact.json"
        artifact.write_text('{"a": 1}')
        words = [
            "emit-receipt",
            "--artifact",
            str(artifact),
            "--allow-hash-only",
            "--out",
            str(out),
        ]
        if case == "receipt-json":
            words = ["--format", "json", *words]
    else:
        fixture = REPO / "tests" / "fixtures" / "cloudtrail" / "minimal-valid.json"
        words = ["read", "cloudtrail", "--input", str(fixture), "--key-id", "k1"]
        if case != "read-stdout":
            words += ["--out", str(out)]
        if case == "read-out-json":
            words = ["--format", "json", *words]
    script = tmp_path / "signal_run.py"
    script.write_text(_SCRIPT)
    mark = tmp_path / "hold-mark"
    err_read, err_write = os.pipe()
    _fill(err_write)
    proc = subprocess.Popen(
        [sys.executable, "-I", str(script), str(REPO), "entry_no_preview_line", "SIGTERM", *words],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=err_write,
        env={**os.environ, "HOLD_MARK": str(mark)},
    )
    os.close(err_write)
    err = bytearray()

    def late_reader():
        while data := os.read(err_read, 65536):
            err.extend(data)

    thread = threading.Thread(target=late_reader, daemon=True)
    _wait_for(mark)  # a signal before the result is written ends the run with ERROR
    time.sleep(0.3)
    assert proc.poll() is None, "the run should be waiting on its stderr"
    proc.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    thread.start()  # only now is stderr read
    try:
        stdout, _ = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    thread.join(timeout=10)
    os.close(err_read)
    assert proc.returncode == 0, bytes(err)[-300:]
    assert b"INTERRUPTED" not in err and b"INTERRUPTED" not in stdout
    if case == "read-stdout":
        assert json.loads(stdout)
    else:
        assert json.loads(out.read_text())


@posix_only
@pytest.mark.parametrize("errno_name", ["ENOSPC", "EIO", "EPIPE", "ECONNRESET", "ENXIO"])
def test_output_that_cannot_be_written_is_discarded(errno_name, tmp_path, monkeypatch):
    import errno

    from specora_verify import _signals

    target = tmp_path / "out.txt"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT)
    try:
        output = _signals._Output(fd)

        def fail(_fd, _data):
            raise OSError(getattr(errno, errno_name), errno_name)

        monkeypatch.setattr(_signals.os, "write", fail)
        assert output.write(b"result") == 6  # discarded, not raised
        monkeypatch.undo()
        os.write(fd, b"after")  # the descriptor now points at the null device
    finally:
        os.close(fd)
    assert target.read_bytes() == b""


@posix_only
def test_a_non_blocking_output_is_waited_on_not_switched(monkeypatch):
    from specora_verify import _signals

    read_end, write_end = os.pipe()
    os.set_blocking(write_end, False)
    try:
        real_write = os.write
        calls = []

        def busy_once(fd, data):
            calls.append(len(data))
            if len(calls) == 1:
                raise BlockingIOError(11, "busy")
            return real_write(fd, data)

        monkeypatch.setattr(_signals.os, "write", busy_once)
        assert _signals._Output(write_end).write(b"whole") == 5
        assert calls == [5, 5]
        assert os.read(read_end, 10) == b"whole"
        assert not os.get_blocking(write_end)
    finally:
        os.close(read_end)
        os.close(write_end)


# A signal that reaches the process just as a protected step starts, two
# different signals at the same moment, and one after the whole result.


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("second", ["SIGTERM", "SIGINT", "SIGHUP"])
def test_a_signal_as_a_protected_step_starts_leaves_later_signals_working(
    second, fmt, tmp_path, monkeypatch
):
    """The step finishes, the mask comes back, and the next signal ends the run."""
    import time

    mark = tmp_path / "mark"
    target = tmp_path / "out"
    monkeypatch.setenv("SIGNAL_MARK", str(mark))
    run = _Run(tmp_path, "entry_mask_race", [*_fmt(fmt), *_VERIFY, "--extract-to",
               str(target)], prefill=True)  # fmt: skip
    _wait_for(mark)
    time.sleep(0.5)
    assert run.proc.poll() is None, "the INTERRUPTED result waits for a reader"
    run.signal(second)
    started = time.monotonic()
    code, _, _ = run.finish(timeout=10)
    assert code == -getattr(signal, second)
    assert time.monotonic() - started < 5
    assert not target.exists()


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
def test_two_different_signals_at_once_during_extraction_still_clean_up(fmt, tmp_path):
    """The cleanup runs to the end; then the run ends by the signal handled second."""
    target = tmp_path / "out"
    proc = _run(tmp_path, "entry_two_at_once", "SIGTERM", *_fmt(fmt), *_VERIFY,
                "--extract-to", str(target))  # fmt: skip
    assert proc.returncode in (-signal.SIGTERM, -signal.SIGINT), (proc.stdout, proc.stderr)
    assert not target.exists()
    assert proc.stdout == ""


class _EndedError(Exception):
    """Raised instead of ending the test process."""


def test_a_handler_run_inside_another_only_records_its_signal(monkeypatch):
    """The outer handler then acts on both; neither signal is lost."""
    from specora_verify import _signals

    class Inside:
        f_code = _signals._on_signal.__code__

    def ended(signum):
        raise _EndedError(signum)

    monkeypatch.setattr(_signals, "_end_by", ended)
    _signals.install()
    try:
        with _signals.owes_cleanup():
            try:
                _signals._on_signal(signal.SIGTERM, Inside())
            except _signals.Stopped:
                pytest.fail("the inner handler acted instead of recording")
            assert _signals._State.deferred == [signal.SIGTERM]
            assert not _signals._State.signalled
            with pytest.raises(_signals.Stopped):
                _signals._on_signal(signal.SIGINT, None)
            # SIGTERM stopped the work; SIGINT waits for the cleanup.
            assert _signals._State.deferred == [signal.SIGINT]
            assert _signals._State.cleanup_due
            _signals._State.deferred.clear()
    finally:
        _signals.release()


def test_a_signal_as_a_protected_step_starts_waits_and_the_mask_comes_back(monkeypatch):
    from specora_verify import _signals

    if not hasattr(signal, "pthread_sigmask"):
        pytest.skip("no signal mask on this platform")
    real = signal.pthread_sigmask
    before = real(signal.SIG_BLOCK, set())

    def mask_then_signal(how, mask):
        old = real(how, mask)
        if how == signal.SIG_BLOCK and set(mask) == _signals._numbers():
            _signals._on_signal(signal.SIGTERM, None)  # what Python runs next
        return old

    _signals.install()
    ran = []
    try:
        monkeypatch.setattr(signal, "pthread_sigmask", mask_then_signal)
        with pytest.raises(_signals.Stopped):
            with _signals.blocked():
                ran.append(True)
        monkeypatch.undo()
        assert ran == [True], "the step ran whole"
        assert real(signal.SIG_BLOCK, set()) == before, "the mask came back"
    finally:
        monkeypatch.undo()
        real(signal.SIG_SETMASK, before)
        _signals.release()


@posix_only
@pytest.mark.parametrize("fmt", ["json", "text"])
@pytest.mark.parametrize("name", SIGNALS)
def test_one_signal_after_the_whole_result_keeps_the_exit_code(name, fmt, tmp_path):
    """Sent the moment the reader has the whole result, while the process exits."""
    script = tmp_path / "scripts" / "signal_run.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(_SCRIPT)
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(build(honest_members()))
    argv = [sys.executable, "-I", str(script), str(REPO), "entry_plain", name, *_fmt(fmt),
            "bundle", "verify", str(bundle), "--allow-unauthenticated"]  # fmt: skip
    reference = subprocess.run(argv, capture_output=True, timeout=60)
    assert reference.returncode == 0
    for _ in range(4):
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert proc.stdout is not None
        got = bytearray()
        while len(got) < len(reference.stdout):
            data = os.read(proc.stdout.fileno(), 1 << 20)
            if not data:
                break
            got.extend(data)
        if proc.poll() is None:
            proc.send_signal(getattr(signal, name))
        got.extend(proc.stdout.read())
        proc.stdout.close()
        assert proc.wait(timeout=30) == 0
        assert bytes(got) == reference.stdout


def test_a_signal_between_the_stop_and_the_cleanup_waits_for_the_cleanup(monkeypatch):
    """After the first signal stops an extraction, the next ends the run only after cleanup."""
    from specora_verify import _signals

    def ended(signum):
        raise _EndedError(signum)

    monkeypatch.setattr(_signals, "_end_by", ended)
    _signals.install()
    steps = []
    try:
        with pytest.raises(_EndedError):
            with _signals.owes_cleanup():
                try:
                    with pytest.raises(_signals.Stopped):
                        _signals._on_signal(signal.SIGTERM, None)
                    _signals._on_signal(signal.SIGINT, None)  # before the cleanup starts
                    steps.append("after the second signal")
                finally:
                    with _signals.cleanup():
                        steps.append("cleanup")
                    steps.append("not reached")
        assert steps == ["after the second signal", "cleanup"]
    finally:
        _signals._State.deferred.clear()
        _signals.release()


def test_a_signal_handled_while_the_stop_is_built_still_ends_the_run(monkeypatch):
    """Python can run a second handler right after the stop is built; it is not lost."""
    from specora_verify import _signals

    real_stopped = _signals.Stopped
    injected = []

    class Probe(real_stopped):
        def __init__(self, *args):
            super().__init__(*args)
            caller = sys._getframe(1)
            if not injected and caller.f_code is _signals._run_deferred.__code__:
                injected.append(True)
                # What the interpreter does when SIGINT arrives just then.
                _signals._on_signal(signal.SIGINT, caller)

    def ended(signum):
        raise _EndedError(signum)

    monkeypatch.setattr(_signals, "Stopped", Probe)
    monkeypatch.setattr(_signals, "_end_by", ended)
    _signals.install()
    try:
        try:
            _signals._on_signal(signal.SIGTERM, None)  # a run still checking: no cleanup owed
        except real_stopped:
            pytest.fail("the second signal was recorded and never acted on")
        except _EndedError as end:
            assert end.args == (signal.SIGINT,)
        else:
            pytest.fail("the first signal did not stop the run")
        assert injected == [True]
    finally:
        _signals._State.deferred.clear()
        _signals.release()
