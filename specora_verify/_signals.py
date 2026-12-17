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

``hold`` is for the command line only. Once a run's result is decided (an
extraction finished, or the command returned), a later signal no longer
stops the run: it is recorded, and the run goes on to print its result and
exit with it. If the output cannot be written at that point (stdout or
stderr is a pipe or socket that nobody reads), waiting would never end, so
after a recorded signal those outputs stop blocking: a write that cannot
proceed fails at once, and ``release`` then ends the process by the signal
it was sent. A library caller that never calls ``install`` is not affected
by ``hold``.

The command-line entry point installs with ``ends_process=True``: the process
ends when the command does, so ``release`` then leaves the three signals
blocked and ignored instead of restoring the defaults. A signal that arrives
after the result is printed, or a second signal while the first is being
handled, can then no longer kill the process with a status that disagrees
with the result it printed. A library caller (``ends_process=False``) gets
its own handlers and signal mask back; a signal recorded while the result
was printed is dropped, unless the output could not be written, in which
case it is sent again, to the caller's own handler.
"""

from __future__ import annotations

import contextlib
import os
import signal
import stat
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
    recorded: int | None = None
    nonblocking: list[int] = []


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
    _State.nonblocking = []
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


def _output_fds() -> list[int]:
    fds: list[int] = []
    for stream in (sys.__stdout__, sys.__stderr__):
        if stream is None:
            continue
        try:
            fd = stream.fileno()
        except (OSError, ValueError):
            continue
        if fd not in fds:
            fds.append(fd)
    return fds


def _stop_blocking_output() -> None:
    """Make stdout and stderr non-blocking where they are pipes or sockets.

    A terminal or a file is left alone: writes to them do not wait on a
    reader, and a terminal's mode is shared with the shell.
    """
    for fd in _output_fds():
        try:
            mode = os.fstat(fd).st_mode
            if (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)) and os.get_blocking(fd):
                os.set_blocking(fd, False)
                _State.nonblocking.append(fd)
        except OSError:
            continue


def _record(signum: int, frame: Any) -> None:
    if _State.recorded is None:
        _State.recorded = signum
        _stop_blocking_output()


def hold() -> None:
    """From now on, record the three signals instead of stopping (command-line runs only)."""
    if not _State.active or _State.holding:
        return
    _State.holding = True
    for number in _State.handled:
        signal.signal(number, _record)


def _restore_blocking() -> None:
    for fd in _State.nonblocking:
        with contextlib.suppress(OSError):
            os.set_blocking(fd, True)
    _State.nonblocking = []


def _flush_output() -> bool:
    """Flush stdout and stderr; False if the output could not be written."""
    written = True
    for stream in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
        if stream is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            written = False
    return written


def _end_by(signum: int) -> None:
    """End the process by ``signum``, as if no handler had been installed."""
    _restore_blocking()
    signal.signal(signum, signal.SIG_DFL)
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signum})
    os.kill(os.getpid(), signum)
    os._exit(128 + signum)  # only reached if the signal did not end the process


def release() -> None:
    """End the hold; drop or act on a recorded signal; restore handlers and mask.

    See the module docstring for what happens to a signal recorded while the
    result was printed.
    """
    if not _State.active:
        return
    recorded = _State.recorded
    unwritten = recorded is not None and not _flush_output()
    if _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
    if unwritten and recorded is not None and _State.ends_process:
        _end_by(recorded)
    _restore_blocking()
    _State.holding = False
    _State.recorded = None
    if _State.ends_process:
        # The process ends with the result just printed: drop held signals
        # and ignore later ones until it has exited.
        for number in _State.handled:
            signal.signal(number, signal.SIG_IGN)
        _State.active = False
        return
    if _CAN_MASK and _State.mask is not None:
        pending = signal.sigpending() & _numbers()
        # Setting a pending signal to "ignore" discards it (POSIX), so the run
        # exits with the result it printed.
        for number in pending:
            saved = signal.signal(number, signal.SIG_IGN)
            signal.signal(number, saved)
    for number, handler in _State.previous.items():
        signal.signal(number, handler)
    if _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, _State.mask)
    handled = _State.handled
    _State.active = False
    _State.previous = {}
    _State.handled = set()
    if unwritten and recorded is not None and recorded in handled:
        os.kill(os.getpid(), recorded)  # to the caller's own handler
