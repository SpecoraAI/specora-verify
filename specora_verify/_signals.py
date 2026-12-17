"""How the command line handles SIGINT, SIGTERM and SIGHUP.

``install`` turns SIGTERM and SIGHUP into ``Stopped`` (a ``KeyboardInterrupt``
subclass, which Python already raises for SIGINT), so a run that is stopped
cleans up what it created and prints one result. A signal whose inherited
disposition is "ignore" is left alone, so a run started with ``nohup`` keeps
running when the terminal hangs up, as it should.

``blocked`` delays the three signals for the length of a short section (an
operation and the bookkeeping that records it, or the removal of what a run
created): a signal that arrives then is raised when the section ends, so the
section is never cut in half.

``hold`` marks the moment a run's result is decided (an extraction finished,
the command returned, or a usage error is about to be printed). From then on
the three signals no longer stop the run: they are recorded, and the run
prints its result and exits with its own exit code.

The command-line entry point (``ends_process=True``) also routes stdout and
stderr through ``_PipeWriter`` when they are pipes or sockets
(``install_output``). Writing then waits for the reader as usual, however
slowly it reads, so a recorded signal never cuts the result short or changes
the exit code. The one exception is a reader that has stopped: after a
recorded signal, if the reader takes no bytes for ``STALL_SECONDS``, the run
gives up on that output. For stdout it ends by the recorded signal (the
reader then holds an incomplete result, and the exit status says the process
was killed by that signal); for stderr it drops the rest of the diagnostics
and goes on, so the result and exit code are unchanged. Without a recorded
signal the run waits for the reader as any program does.

``release`` writes out everything still buffered while signals are still
recorded, so a result that fits in a buffer is covered too. Then, for the
entry point, the three signals stay blocked and ignored until the process
exits, so a later signal cannot change the exit status. A program that calls
``cli.main`` itself (``ends_process=False``) gets its own handlers and
signal mask back; a signal recorded after the result was decided is dropped,
and its own output streams are used as they are.
"""

from __future__ import annotations

import contextlib
import io
import os
import select
import signal
import stat
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

_NAMES = ("SIGINT", "SIGTERM", "SIGHUP")
_CAN_MASK = hasattr(signal, "pthread_sigmask")

# After a recorded signal, how long a reader may take no bytes at all before
# the run gives up on that output.
STALL_SECONDS = 3.0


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
    recorded: int | None = None
    writers: list[_PipeWriter] = []


def _numbers() -> set[int]:
    return {n for n in (getattr(signal, name, None) for name in _NAMES) if n is not None}


def install(ends_process: bool = False) -> None:
    """Handle SIGTERM and SIGHUP like SIGINT for this run, leaving ignored signals ignored.

    ``ends_process`` is for the command-line entry point only (see the module
    docstring). Safe to call more than once; only the main thread can install
    handlers.
    """
    if _State.active or threading.current_thread() is not threading.main_thread():
        return
    _State.ends_process = ends_process
    handled: set[int] = set()
    previous: dict[int, Any] = {}
    for number in _numbers():
        current = signal.getsignal(number)
        if current is signal.SIG_IGN:
            continue  # nohup and similar: the caller asked for this signal to be ignored
        handled.add(number)
        previous[number] = current
        if number != signal.SIGINT:
            signal.signal(number, _raise_stopped)
        elif current is not signal.default_int_handler:
            signal.signal(number, signal.default_int_handler)
    _State.handled = handled
    _State.previous = previous
    _State.mask = set(signal.pthread_sigmask(signal.SIG_BLOCK, set())) if _CAN_MASK else None
    _State.holding = False
    _State.recorded = None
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


class _PipeWriter(io.RawIOBase):
    """Writes to a pipe or socket, waiting for the reader as long as it drains.

    See the module docstring for when it stops waiting.
    """

    def __init__(self, fd: int, ends_by_signal: bool) -> None:
        super().__init__()
        self.fd = fd
        self.ends_by_signal = ends_by_signal  # stdout: True; stderr: drop the rest
        self.dropping = False
        self.switched = False

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self.fd

    def write(self, data: Any) -> int:
        view = memoryview(data).cast("B")
        total = len(view)
        stalled_since: float | None = None
        while view and not self.dropping:
            try:
                written = os.write(self.fd, view)
            except BlockingIOError:
                written = 0
            if written:
                view = view[written:]
                stalled_since = None
                continue
            # No progress: the descriptor is non-blocking (after a recorded
            # signal, or as inherited) and the pipe is full.
            now = time.monotonic()
            if _State.recorded is None:
                stalled_since = None
                _wait_writable(self.fd, 0.5)
                continue
            if stalled_since is None:
                stalled_since = now
            if now - stalled_since >= STALL_SECONDS:
                self._give_up()
                break
            _wait_writable(self.fd, STALL_SECONDS - (now - stalled_since))
        return total

    def switch_to_nonblocking(self) -> None:
        with contextlib.suppress(OSError):
            if os.get_blocking(self.fd):
                os.set_blocking(self.fd, False)
                self.switched = True

    def restore_blocking(self) -> None:
        if self.switched:
            with contextlib.suppress(OSError):
                os.set_blocking(self.fd, True)
            self.switched = False

    def _give_up(self) -> None:
        recorded = _State.recorded
        if self.ends_by_signal and recorded is not None:
            _end_by(recorded)
        self.dropping = True


def _wait_writable(fd: int, timeout: float) -> None:
    with contextlib.suppress(OSError, ValueError):
        select.select([], [fd], [], max(timeout, 0.0))


def _is_pipe(fd: int) -> bool:
    try:
        mode = os.fstat(fd).st_mode
    except OSError:
        return False
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)


def install_output() -> None:
    """Route stdout and stderr through ``_PipeWriter`` where they are pipes or sockets.

    For the command-line entry point only, right after ``install``.
    """
    if not _State.active or not _State.ends_process or _State.writers:
        return
    for attr in ("stdout", "stderr"):
        stream = getattr(sys, attr)
        if stream is None:
            continue
        try:
            fd = stream.fileno()
        except (OSError, ValueError, AttributeError):
            continue
        if not _is_pipe(fd):
            continue
        stream.flush()
        writer = _PipeWriter(fd, ends_by_signal=attr == "stdout")
        wrapped = io.TextIOWrapper(
            io.BufferedWriter(writer),
            encoding=stream.encoding,
            errors=stream.errors,
            line_buffering=stream.line_buffering,
            write_through=getattr(stream, "write_through", False),
        )
        setattr(sys, attr, wrapped)
        _State.writers.append(writer)


def _record(signum: int, frame: Any) -> None:
    if _State.recorded is None:
        _State.recorded = signum
        for writer in _State.writers:
            writer.switch_to_nonblocking()


def hold() -> None:
    """From now on, record the three signals instead of stopping (see the module docstring)."""
    if not _State.active or _State.holding:
        return
    _State.holding = True
    with blocked():  # all three switch together
        for number in _State.handled:
            signal.signal(number, _record)


def _restore_blocking() -> None:
    for writer in _State.writers:
        writer.restore_blocking()


def _flush_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        with contextlib.suppress(OSError, ValueError):
            stream.flush()


def _end_by(signum: int) -> None:
    """End the process by ``signum``, as if no handler had been installed."""
    _restore_blocking()
    signal.signal(signum, signal.SIG_DFL)
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signum})
    os.kill(os.getpid(), signum)
    os._exit(128 + signum)  # only reached if the signal did not end the process


def release() -> None:
    """Write out what is buffered, then end the hold and restore or ignore the signals.

    See the module docstring.
    """
    if not _State.active:
        return
    hold()  # a signal from here on is recorded, never raised
    _flush_output()
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    _restore_blocking()
    _State.holding = False
    _State.recorded = None
    if _State.ends_process:
        # The process ends with the result just written: drop recorded
        # signals and ignore later ones until it has exited.
        for number in _State.handled:
            signal.signal(number, signal.SIG_IGN)
        _State.active = False
        return
    if _CAN_MASK and _State.mask is not None:
        pending = signal.sigpending() & _numbers()
        # Setting a pending signal to "ignore" discards it (POSIX), so the run
        # returns the result it printed.
        for number in pending:
            saved = signal.signal(number, signal.SIG_IGN)
            signal.signal(number, saved)
    for number, handler in _State.previous.items():
        signal.signal(number, handler)
    if _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, _State.mask)
    _State.active = False
    _State.previous = {}
    _State.handled = set()
