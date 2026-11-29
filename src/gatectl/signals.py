"""SIGTERM, SIGINT and SIGHUP: record the first one, let the running code notice and clean up.

A ``Trap`` installs handlers that only set a flag (the first signal number wins; later ones are
ignored, so a second signal can never abort a clean-up that is under way). Nothing is raised from
a handler: the runner's loop, the agent session and the engine poll ``Trap.is_set`` at the
points where they can stop what they started (interface.md, Check order, Signals), and
``Trap.checkpoint`` raises ``Terminated`` there. ``Terminated`` is a ``BaseException`` so that no
``except Exception`` of a check or of the failure policy can turn a signal into a verdict; the
``finally`` blocks and context managers on the way out remove the files and release the slot.
``cli.main`` turns it into the exit code 128 plus the signal number.

Handlers can only be installed from the main thread; elsewhere the trap is inert (never set).

The trap must outlive the decision: ``cli.main`` wraps its work in ``holding()`` and the engine
and the probe enter their trap through ``install()``, which hands it to that holder, so the
handlers stay flag-only until the result is printed, ``after_detach`` ran and the last stderr
line is written. A signal that arrives after the answer exists changes nothing. Before the
engine installs its trap (the state is not known yet) nothing is trapped.
"""

from __future__ import annotations

import contextlib
import signal
import threading
from collections.abc import Iterator
from types import FrameType, TracebackType
from typing import Any

HANDLED = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class Terminated(BaseException):  # noqa: N818 - not an error: a request to stop
    """A handled signal ended the run. ``signum`` is the first signal received."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum

    @property
    def exit_code(self) -> int:
        return 128 + self.signum


def name_of(signum: int) -> str:
    try:
        return signal.Signals(signum).name
    except ValueError:
        return f"SIG{signum}"


class Trap:
    """Context manager: flag-only handlers for ``HANDLED`` while it is entered; the previous
    handlers come back on exit."""

    def __init__(self) -> None:
        self.signum: int | None = None
        self._saved: dict[int, Any] = {}

    def _on_signal(self, signum: int, frame: FrameType | None) -> None:
        if self.signum is None:
            self.signum = signum

    def is_set(self) -> bool:
        return self.signum is not None

    def checkpoint(self) -> None:
        """Raise ``Terminated`` when a signal has arrived."""
        if self.signum is not None:
            raise Terminated(self.signum)

    def terminated(self) -> Terminated:
        return Terminated(self.signum if self.signum is not None else signal.SIGTERM)

    def __enter__(self) -> Trap:
        if threading.current_thread() is threading.main_thread():
            for sig in HANDLED:
                try:
                    self._saved[sig] = signal.signal(sig, self._on_signal)
                except (OSError, ValueError):
                    pass
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        for sig, previous in self._saved.items():
            try:
                signal.signal(sig, previous)
            except (OSError, ValueError, TypeError):  # None: installed from C, not restorable
                pass
        self._saved.clear()


_holder: contextlib.ExitStack | None = None
_held: list[Trap] = []


@contextlib.contextmanager
def holding() -> Iterator[None]:
    """Keep every trap installed through ``install`` alive until this block ends."""
    global _holder  # noqa: PLW0603 - one process-wide holder, set by the entry point
    stack = contextlib.ExitStack()
    previous, _holder = _holder, stack
    saved, _held[:] = list(_held), []
    try:
        yield
    finally:
        _holder = previous
        _held[:] = saved
        stack.close()


def pending() -> bool:
    """Whether a handled signal already reached a trap that ``install`` handed to the holder."""
    return any(trap.is_set() for trap in _held)


def install(local: contextlib.ExitStack) -> Trap:
    """Install a ``Trap``; it ends with the enclosing ``holding()`` block when there is one, else
    with ``local`` (a caller that is not ``cli.main``)."""
    stack = _holder if _holder is not None else local
    trap = stack.enter_context(Trap())
    if _holder is not None:
        _held.append(trap)
    return trap
