"""A fake ``Gateway`` for tests: records every spec it is given and returns scripted children.

Tests pass it wherever code takes a ``Gateway``; nothing patches ``subprocess``. The spec is
validated by ``ChildSpec`` itself, so the fake cannot be handed a child the real gateway would
refuse.
"""

from __future__ import annotations

import io
import signal
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO

from gatectl.gateway import Child, ChildSpec, Stdio


@dataclass
class FakeResult:
    """What a scripted child produces."""

    stdout: bytes = b""
    stderr: bytes = b""
    returncode: int = 0
    running: bool = False  # True: poll() is None until a signal arrives or wait() is called


class _RecordingStdin(io.BytesIO):
    """A stdin pipe that keeps what was written to it after the code under test closes it."""

    final: bytes = b""

    def close(self) -> None:
        if not self.closed:
            self.final = self.getvalue()
        super().close()


class FakeChild:
    def __init__(
        self,
        spec: ChildSpec,
        result: FakeResult,
        pid: int,
        on_release: Callable[[], bytes] | None = None,
    ) -> None:
        self.spec = spec
        self._on_release = on_release
        self.pid = pid
        self.own_group = spec.own_group
        self.stdin: IO[bytes] | None = _RecordingStdin() if spec.stdin is Stdio.PIPE else None
        self.stdout: IO[bytes] | None = (
            io.BytesIO(result.stdout) if spec.stdout is Stdio.PIPE else None
        )
        self.stderr: IO[bytes] | None = (
            io.BytesIO(result.stderr) if spec.stderr is Stdio.PIPE else None
        )
        self.signals: list[int] = []
        self._exit_code: int | None = None if result.running else result.returncode
        self.reaped = False  # set by poll()/wait(); a reaped child no longer takes signals
        self.released = False  # ``release()`` was called (a gated child may now run)
        self.release_timeout: float | None = None  # what ``release`` was given
        # What the gateway's first child (the watchdog) had been sent when ``release`` ran.
        self.first_child_stdin_at_release: bytes | None = None

    @property
    def stdin_written(self) -> bytes:
        """Everything written to the stdin pipe, kept after it was closed."""
        stdin = self.stdin
        return stdin.final if isinstance(stdin, _RecordingStdin) else b""

    def poll(self) -> int | None:
        if self._exit_code is not None:
            self.reaped = True
        return self._exit_code

    def wait(self, timeout: float | None = None) -> int:
        """Reap the child. A running one that was never signalled raises ``TimeoutError``
        at once (the fake never blocks), whatever ``timeout`` is."""
        if self._exit_code is None:
            if not self.signals:
                raise TimeoutError(f"fake child {self.pid} still running")
            self._exit_code = -self.signals[-1]
        self.reaped = True
        return self._exit_code

    def wait_exited(self, timeout: float | None = None) -> bool:
        """True once the child exited (without reaping it); False while it is running."""
        return self._exit_code is not None

    def release(self, timeout: float | None = None) -> None:
        self.released = True
        self.release_timeout = timeout
        if self._on_release is not None:
            self.first_child_stdin_at_release = self._on_release()

    def signal_group(self, sig: int) -> None:
        if not self.own_group:
            raise ValueError("child is not in its own process group")
        if self.reaped:
            return
        self.signals.append(sig)
        if self._exit_code is None and sig == signal.SIGKILL:
            self._exit_code = -sig


Script = Callable[[ChildSpec], FakeResult]


@dataclass
class FakeGateway:
    """Records ``calls`` (the specs, in order) and ``children``; ``script`` decides each result."""

    script: Script = lambda spec: FakeResult()
    calls: list[ChildSpec] = field(default_factory=list)
    children: list[FakeChild] = field(default_factory=list)
    _next_pid: int = 1000

    def start(self, spec: ChildSpec) -> Child:
        self.calls.append(spec)
        child = FakeChild(spec, self.script(spec), self._next_pid, self._first_child_stdin)
        self._next_pid += 1
        self.children.append(child)
        return child

    def _first_child_stdin(self) -> bytes:
        stdin = self.children[0].stdin
        return stdin.getvalue() if isinstance(stdin, io.BytesIO) else b""
