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
  its bookkeeping, or the cleanup) so it is never cut in half; a signal that
  arrives then counts as soon as the section ends.
- The entry point (``install_output``) wraps stdout and stderr: output that
  cannot be written (``EPIPE``, a closed terminal's ``EIO``, a full disk) is
  discarded without a traceback, and a descriptor another program left
  non-blocking is waited on with ``select``, never switched to blocking. The
  first text written to stdout calls ``hold``.

``release`` writes out what is buffered while holding. For the entry point it
keeps holding until the process exits; a program that calls ``cli.main``
itself gets its own handlers and signal mask back.
"""

from __future__ import annotations

import contextlib
import io
import os
import select
import signal
import sys
import threading
from collections.abc import Iterator
from typing import Any

_NAMES = ("SIGINT", "SIGTERM", "SIGHUP")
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


def _on_signal(signum: int, frame: Any) -> None:
    """The first signal stops the run (or is held); any later one ends it at once."""
    if _State.signalled:
        _end_by(signum)
    _State.signalled = True
    if not _State.holding:
        raise Stopped(signum)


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
        wrapped = kind(
            io.BufferedWriter(_Output(fd)),
            encoding=stream.encoding,
            errors=stream.errors,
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
        return  # still holding until the process exits: a second signal ends it
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    _State.active = _State.holding = False
    for number, handler in _State.previous.items():
        signal.signal(number, handler)
    if _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, _State.mask)
