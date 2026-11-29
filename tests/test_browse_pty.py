"""Real-terminal tests of ``gatectl browse``: it draws, quits on q, refuses a pipe, ends with
128 plus the signal after restoring the terminal, and ends when the terminal disappears.

Every wait is gated on output (the first decision id on screen), never a sleep, and is bounded.
The child runs with a scratch HOME and ``TERM=xterm``; only its exact pid is signalled."""

from __future__ import annotations

import os
import pty
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.command_util import config_file, isolate, rule
from tests.history_util import did, put_decision, ts
from tests.proc_util import Tracker

pytestmark = pytest.mark.skipif(not hasattr(pty, "openpty"), reason="needs a pty")


def _read_until(fd: int, needle: bytes, seconds: float) -> bytes:
    data = b""
    deadline = time.monotonic() + seconds
    while needle not in data and time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
    return data


RMCUP = b"\x1b[?1049l"  # the terminal is restored
WAIT = 60.0


def _drain(fd: int, proc: subprocess.Popen[bytes], seconds: float) -> bytes:
    """Everything the child wrote until it exited and the master reached EOF (bounded)."""
    data = b""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:  # EIO: the slave side is closed everywhere
                break
            if not chunk:
                break
            data += chunk
        elif proc.poll() is not None:
            break
    return data


def _setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[list[str], dict[str, str]]:
    state = isolate(monkeypatch, tmp_path)
    put_decision(state, did(1), when=ts(1), policy="p", object_id="PR-4242")
    config = config_file(tmp_path, {"policies": {"p": {"checks": [rule()]}}})
    home = tmp_path / "home"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_STATE_HOME": str(home / "state"),
        "TERM": "xterm",
        "LANG": "C.UTF-8",
        "LINES": "24",
        "COLUMNS": "80",
    }
    return [sys.executable, "-m", "gatectl", "browse", "--config", config], env


def _start(
    argv: list[str], env: dict[str, str], tracker: Tracker
) -> tuple[subprocess.Popen[bytes], int, bytes]:
    """Start browse on a new pty and wait until the first decision is on screen."""
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(  # noqa: S603
            argv, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True
        )
    finally:
        os.close(slave)
    tracker.track_child(proc.pid)
    shown = _read_until(master, did(1).encode(), WAIT)
    assert did(1).encode() in shown
    return proc, master, shown


@pytest.mark.parametrize(
    ("sig", "code"), [(signal.SIGTERM, 143), (signal.SIGINT, 130), (signal.SIGHUP, 129)]
)
def test_a_signal_restores_the_terminal_and_exits_128_plus_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tracker: Tracker, sig: int, code: int
) -> None:
    argv, env = _setup(monkeypatch, tmp_path)
    proc, master, shown = _start(argv, env, tracker)
    try:
        os.kill(proc.pid, sig)
        rest = _drain(master, proc, WAIT)
        assert proc.wait(timeout=WAIT) == code
        assert RMCUP in shown + rest
    finally:
        os.close(master)


def test_a_terminal_that_disappears_without_a_signal_ends_browse(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tracker: Tracker
) -> None:
    argv, env = _setup(monkeypatch, tmp_path)
    proc, master, _ = _start(argv, env, tracker)
    os.close(master)  # no SIGHUP: the child has another controlling terminal or none
    assert proc.wait(timeout=WAIT) == 0


def test_browse_draws_quits_on_q_and_refuses_a_pipe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tracker: Tracker
) -> None:
    argv, env = _setup(monkeypatch, tmp_path)

    # not a terminal: exit 2 and the fixed line, nothing on stdout
    piped = subprocess.run(  # noqa: S603
        argv, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=60, check=False
    )
    assert piped.returncode == 2 and piped.stdout == b""
    assert piped.stderr.startswith(b"gatectl: usage: browse needs a terminal")

    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(  # noqa: S603
            argv, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True
        )
        tracker.track_child(proc.pid)
        os.close(slave)
        slave = -1
        shown = _read_until(master, did(1).encode(), 30)
        assert did(1).encode() in shown
        os.write(master, b"q")
        assert proc.wait(timeout=30) == 0
        rest = _read_until(master, b"\x1b[?1049l", 5)  # the terminal is restored (rmcup)
        assert b"\x1b[?1049l" in shown + rest
    finally:
        os.close(master)
        if slave != -1:
            os.close(slave)
