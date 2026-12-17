"""How the command line handles SIGINT, SIGTERM and SIGHUP, and a closed output.

- Before a result is decided, the first of these signals stops the run:
  ``install`` turns SIGTERM and SIGHUP into ``Stopped`` (a
  ``KeyboardInterrupt``, as Python already raises for SIGINT), the run
  cleans up and gives the INTERRUPTED result. A signal inherited as ignored
  (``nohup``) stays ignored.
- ``hold`` marks the moment a result is decided (or a command starts
  writing its output). From then on one signal is held: the result is
  written in full with ordinary blocking writes, however slowly the reader
  reads, and the run exits with the result's own code. A second signal while
  held ends the run at once by that signal, so a reader that never reads
  cannot trap the run.
- ``blocked`` delays the signals for a short section (one file operation and
  its bookkeeping, or the cleanup) so it is never cut in half.
- The entry point (``install_output``) wraps stdout and stderr so that a
  closed output (``EPIPE``, as with ``| head -c 100``) never raises: what is
  left to write is discarded and the run exits with the result's own code.
  The wrapper also holds signals from the first byte written to stdout.

``release`` writes out what is buffered while still holding, then, for the
entry point, ignores the three signals until the process exits. A program
that calls ``cli.main`` itself gets its own handlers and signal mask back.
"""

from __future__ import annotations

import contextlib
import io
import os
import signal
import sys
import threading
from collections.abc import Iterator
from typing import Any

_NAMES = ("SIGINT", "SIGTERM", "SIGHUP")
_CAN_MASK = hasattr(signal, "pthread_sigmask")


class Stopped(KeyboardInterrupt):
    """SIGTERM or SIGHUP, handled like Ctrl-C: cleanup runs and one result is printed."""


def _raise_stopped(signum: int, frame: Any) -> None:
    raise Stopped(signum)


class _State:
    active = False
    handled: set[int] = set()
    previous: dict[int, Any] = {}
    mask: set[int] | None = None
    ends_process = False
    holding = False
    signalled = False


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
        if number != signal.SIGINT:
            signal.signal(number, _raise_stopped)
        elif current is not signal.default_int_handler:
            signal.signal(number, signal.default_int_handler)
    _State.mask = set(signal.pthread_sigmask(signal.SIG_BLOCK, set())) if _CAN_MASK else None
    _State.holding = _State.signalled = False
    _State.active = True


@contextlib.contextmanager
def blocked() -> Iterator[None]:
    """Delay SIGINT, SIGTERM and SIGHUP until the block ends."""
    if not _CAN_MASK:
        yield
        return
    before = signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def _end_by(signum: int) -> None:
    """End the process by ``signum``, as if no handler had been installed."""
    signal.signal(signum, signal.SIG_DFL)
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signum})
    os.kill(os.getpid(), signum)
    os._exit(128 + signum)  # only reached if the signal did not end the process


def _held(signum: int, frame: Any) -> None:
    if _State.signalled:
        _end_by(signum)
    _State.signalled = True


def hold(signalled: bool = False) -> None:
    """From now on hold one signal; a second ends the run by it.

    ``signalled`` says the run was already stopped by a signal (it is about
    to print INTERRUPTED), so the next signal is the second one.
    """
    if not _State.active or not _main_thread():
        return
    _State.signalled = _State.signalled or signalled
    if _State.holding:
        return
    _State.holding = True
    with blocked():  # all three switch together
        for number in _State.handled:
            signal.signal(number, _held)


class _Output(io.RawIOBase):
    """stdout or stderr: blocking writes; a closed output is discarded, never raised."""

    def __init__(self, fd: int, holds: bool) -> None:
        super().__init__()
        self.fd, self.holds = fd, holds

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self.fd

    def isatty(self) -> bool:
        return os.isatty(self.fd)

    def write(self, data: Any) -> int:
        if self.holds:
            hold()  # output has started: one signal no longer cuts it
        try:
            return os.write(self.fd, data)
        except BrokenPipeError:
            # Nobody reads any more: send the rest to the null device, so the
            # run still exits with its own code.
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, self.fd)
            os.close(null)
            return len(memoryview(data))


def install_output() -> None:
    """Wrap stdout and stderr in ``_Output`` (command-line entry point only)."""
    for attr in ("stdout", "stderr"):
        stream = getattr(sys, attr)
        try:
            fd = stream.fileno()
        except (OSError, ValueError, AttributeError):
            continue
        stream.flush()
        wrapped = io.TextIOWrapper(
            io.BufferedWriter(_Output(fd, holds=attr == "stdout")),
            encoding=stream.encoding,
            errors=stream.errors,
            line_buffering=stream.line_buffering,
        )
        setattr(sys, attr, wrapped)


def release() -> None:
    """Write out what is buffered while holding, then ignore (entry point) or restore."""
    if not _State.active:
        return
    hold()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError, AttributeError):
            stream.flush()
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    _State.active = _State.holding = False
    if _State.ends_process:
        # The process ends with the result just written: ignore later
        # signals until it has exited.
        for number in _State.handled:
            signal.signal(number, signal.SIG_IGN)
        return
    for number, handler in _State.previous.items():
        signal.signal(number, handler)
    if _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, _State.mask)
