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

``hold`` is for the command line only. Once a run has written its result to
disk (an extraction finished), every later signal is held until the run has
printed that result; ``release`` then drops held signals, so the process exits
with the result it printed. A library caller that never calls ``install`` is
not affected by ``hold``.

The command-line entry point installs with ``ends_process=True``: the process
ends when the command does, so ``release`` then leaves the three signals
blocked and ignored instead of restoring the defaults. A signal that arrives
after the result is printed, or a second signal while the first is being
handled, can then no longer kill the process with a status that disagrees
with the result it printed.
"""

from __future__ import annotations

import contextlib
import signal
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
        if number != signal.SIGINT:
            previous[number] = signal.signal(number, _raise_stopped)
        elif current is not signal.default_int_handler:
            previous[number] = signal.signal(number, signal.default_int_handler)
    _State.handled = handled
    _State.previous = previous
    _State.mask = set(signal.pthread_sigmask(signal.SIG_BLOCK, set())) if _CAN_MASK else None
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


def hold() -> None:
    """From now until ``release``, hold the three signals (command-line runs only)."""
    if _State.active and _CAN_MASK:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())


def release() -> None:
    """Drop any held signal, restore the handlers and the signal mask from before ``install``."""
    if not _State.active:
        return
    if _State.ends_process:
        # The process ends with the result just printed: drop held signals
        # and ignore later ones until it has exited.
        if _CAN_MASK:
            signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
        for number in _State.handled:
            signal.signal(number, signal.SIG_IGN)
        _State.active = False
        return
    if _CAN_MASK and _State.mask is not None:
        signal.pthread_sigmask(signal.SIG_BLOCK, _numbers())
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
    _State.active = False
    _State.previous = {}
    _State.handled = set()
