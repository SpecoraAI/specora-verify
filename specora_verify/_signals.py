"""How the command line handles SIGINT, SIGTERM and SIGHUP, and output that cannot be written.

- ``install`` gives the three signals one handler, ``_on_signal``. A signal
  inherited as ignored (``nohup``) stays ignored.
- The first signal before a result is decided raises ``Stopped`` (a
  ``KeyboardInterrupt``): the run cleans up and gives the INTERRUPTED result.
- ``hold`` marks the moment a result is decided (or a command starts writing
  its output). From then on the first signal is only recorded: the result is
  written in full with ordinary blocking writes, however slowly the reader
  reads, and the run exits with the result's own code.
- After the first signal, held or not, any later one ends the run at once by
  that signal, so a reader that never reads cannot trap the run.
- ``blocked`` delays the signals for a short section (one file operation and
  its bookkeeping) so it is never cut in half: the mask stops new deliveries,
  and a signal the handler sees inside the section anyway (one that reached
  the process just before the mask took effect) is only recorded. Recorded
  signals count, in order, as soon as the section ends. The mask is restored
  on every way out of the section.
- ``owes_cleanup`` marks work that must be undone if a signal stops it (an
  extraction). Once the first signal has stopped that work, any later signal
  waits until ``cleanup`` (the undoing, itself a blocked section) is done,
  and then ends the run at once.
- The entry point (``install_output``) wraps stdout and stderr: output that
  cannot be written (``EPIPE``, a closed terminal's ``EIO``, a full disk) is
  discarded without a traceback, and a descriptor another program left
  non-blocking is waited on with ``select``, never switched to blocking. The
  first text written to stdout calls ``hold``.

``release`` writes out what is buffered while holding. For the entry point it
keeps holding; ``finish``, called as the entry point exits with a code, then
ignores the three signals so the interpreter's own shutdown (which puts back
the default action) cannot replace that code. A program that calls
``cli.main`` itself gets its own handlers and signal mask back.
"""

from __future__ import annotations

import contextlib
import io
import os
import select
import signal
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

_NAMES = ("SIGINT", "SIGTERM", "SIGHUP")
# Windows has no signal mask; there each call below is skipped. The
# ``sys.platform`` test is what lets a type checker see that.
_CAN_MASK = hasattr(signal, "pthread_sigmask")


class Stopped(KeyboardInterrupt):
    """The first SIGINT, SIGTERM or SIGHUP: cleanup runs and one result is printed."""


class _State:
    active = False
    handled: set[int] = set()
    previous: dict[int, Any] = {}
    mask: set[int] | None = None
    ends_process = False
    holding = False
    signalled = False
    depth = 0  # protected sections (``blocked``) now open
    owed = 0  # open ``owes_cleanup`` scopes
    cleanup_due = False  # a signal stopped work that owes a cleanup
    deferred: list[int] = []


def _numbers() -> set[int]:
    return {n for n in (getattr(signal, name, None) for name in _NAMES) if n is not None}


def _main_thread() -> bool:
    return threading.current_thread() is threading.main_thread()


def install(ends_process: bool = False) -> None:
    """Handle SIGTERM and SIGHUP like SIGINT for this run, leaving ignored signals ignored."""
    if _State.active or not _main_thread():
        return
    _State.ends_process = ends_process
    _State.handled, _State.previous = set(), {}
    for number in _numbers():
        current = signal.getsignal(number)
        if current is signal.SIG_IGN:
            continue  # nohup and similar: the caller asked for this signal to be ignored
        _State.handled.add(number)
        _State.previous[number] = current
        signal.signal(number, _on_signal)
    _State.mask = None
    if sys.platform != "win32" and _CAN_MASK:
        _State.mask = set(signal.pthread_sigmask(signal.SIG_BLOCK, set()))
    _State.holding = _State.signalled = _State.cleanup_due = False
    _State.depth = _State.owed = 0
    _State.deferred = []
    _State.active = True


@contextlib.contextmanager
def blocked(ends_cleanup: bool = False) -> Iterator[None]:
    """Delay SIGINT, SIGTERM and SIGHUP until the block ends.

    The depth is raised before the mask changes, so the handler only records
    a signal from then on; the mask is set inside the ``try``, so it is
    restored however the block ends.
    """
    main = _main_thread()
    if main:
        _State.depth += 1
    before: set[int] | None = None
    try:
        if sys.platform != "win32" and _CAN_MASK:
            before = set(signal.pthread_sigmask(signal.SIG_BLOCK, _numbers()))
        yield
    finally:
        if sys.platform != "win32" and before is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)
        if main:
            _State.depth -= 1
            if ends_cleanup and not _State.depth:
                _State.cleanup_due = False
            _run_deferred()


def cleanup() -> contextlib.AbstractContextManager[None]:
    """The undoing of stopped work: a blocked section after which waiting signals count."""
    return blocked(ends_cleanup=True)


@contextlib.contextmanager
def owes_cleanup() -> Iterator[None]:
    """Work that ``cleanup`` undoes if a signal stops it."""
    main = _main_thread()
    if main:
        _State.owed += 1
    try:
        yield
    finally:
        if main:
            _State.owed -= 1
            if not _State.owed:
                _State.cleanup_due = False
                _run_deferred()


def _end_by(signum: int) -> None:
    """End the process by ``signum``, as if no handler had been installed.

    Windows cannot end a process by a signal: ``os.kill`` there terminates it
    with ``signum`` as the exit code, which would read as a verdict's code
    (2 for SIGINT). There the run exits with 128 + ``signum`` instead.
    """
    signal.signal(signum, signal.SIG_DFL)
    if sys.platform != "win32":
        if _CAN_MASK:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signum})
        os.kill(os.getpid(), signum)
    os._exit(128 + signum)  # only reached if the signal did not end the process


def _waiting() -> bool:
    """True while a signal must only be recorded: a protected section, or a cleanup due."""
    return bool(_State.depth) or _State.cleanup_due


def _on_signal(signum: int, frame: Any) -> None:
    """The first signal stops the run (or is held); any later one ends it at once.

    Python can run this handler inside another call of it, or inside
    ``_run_deferred``, when a second signal arrives just then. Acting there
    would raise out of the outer call before it has recorded its own signal,
    and that signal would be lost; so the inner call only records, and the
    outer one acts on both, in order.
    """
    _State.deferred.append(signum)
    if frame is not None and frame.f_code in _HANDLER_CODE:
        return
    _run_deferred()


def _run_deferred() -> None:
    """Act on recorded signals in order, unless they must still wait."""
    while _State.deferred and not _waiting():
        signum = _State.deferred.pop(0)
        # Built before the last look at the recorded signals: Python can run
        # a handler after a call to C code (such as building this exception),
        # though not on the return from a Python call, and one that ran
        # between that look and the raise would be recorded here and never
        # acted on.
        stop = Stopped(signum)
        if _State.signalled:
            _end_by(signum)
        _State.signalled = True
        if _State.holding:
            continue
        if _State.owed:
            _State.cleanup_due = True  # later signals wait for the cleanup
        elif _State.deferred:
            _end_by(_State.deferred[0])  # no cleanup to wait for
        raise stop


_HANDLER_CODE = frozenset(f.__code__ for f in (_on_signal, _run_deferred, _waiting))


def hold() -> None:
    """From now on a first signal is held instead of stopping the run."""
    if _State.active and _main_thread():
        _State.holding = True


class _Output(io.RawIOBase):
    """stdout or stderr: blocking writes; a closed output is discarded, never raised."""

    def __init__(self, fd: int) -> None:
        super().__init__()
        self.fd = fd

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self.fd

    def isatty(self) -> bool:
        return os.isatty(self.fd)

    def write(self, data: Any) -> int:
        while True:
            try:
                return os.write(self.fd, data)
            except BlockingIOError:
                # Inherited non-blocking: wait until writable, mode unchanged.
                # Windows can wait with select only on sockets: poll instead.
                if sys.platform == "win32":
                    time.sleep(0.01)
                else:
                    select.select([], [self.fd], [])
            except OSError:
                # Closed or failed output (EPIPE, EIO, ...): send the rest to
                # the null device, so the run still exits with its own code.
                null = os.open(os.devnull, os.O_WRONLY)
                os.dup2(null, self.fd)
                os.close(null)
                return len(memoryview(data))


class _Text(io.TextIOWrapper):
    """stdout: the first text written holds signals, so a result is never cut."""

    def write(self, text: str) -> int:
        hold()
        return super().write(text)


def install_output() -> None:
    """Wrap stdout and stderr in ``_Output`` (command-line entry point only)."""
    for attr in ("stdout", "stderr"):
        stream = getattr(sys, attr)
        try:
            fd = stream.fileno()
        except (OSError, ValueError, AttributeError):
            continue
        stream.flush()
        kind = _Text if attr == "stdout" else io.TextIOWrapper
        # newline="\n": every line ends in "\n" on every platform, so output
        # (canonical JSON included) has the same bytes on Windows.
        wrapped = kind(
            io.BufferedWriter(_Output(fd)),
            encoding=stream.encoding,
            errors=stream.errors,
            newline="\n",
            line_buffering=stream.line_buffering,
        )
        setattr(sys, attr, wrapped)


def release() -> None:
    """Write out what is buffered while holding; a library caller gets its handlers back."""
    if not _State.active:
        return
    hold()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError, AttributeError):
            stream.flush()
    if _State.ends_process:
        return  # still holding until ``finish``: a second signal ends the run
    if sys.platform != "win32" and _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    _State.active = _State.holding = False
    for number, handler in _State.previous.items():
        signal.signal(number, handler)
    if sys.platform != "win32" and _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, _State.mask)


def finish(code: object) -> None:
    """The entry point is exiting with ``code``: nothing is left to write.

    Ignore the handled signals, so a late one cannot replace the exit code
    once the interpreter's shutdown puts back the default action. Only for a
    numeric code: a message code is still printed during shutdown, and a
    second signal must be able to end a run whose stderr is never read.
    """
    if not (_State.active and _State.ends_process and _main_thread()):
        return
    if code is not None and not isinstance(code, int):
        return
    hold()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError, AttributeError):
            stream.flush()
    for number in _State.handled:
        signal.signal(number, signal.SIG_IGN)
