"""Awaited ``post-state-change`` hooks of a real ``gatectl set`` process (#31): the result is
printed and the caller's pipes close before the hook ends, the timeout and the signals, and the
exit code never changes.

Every pid (the hook and the lifeline watchdog, found read-only through /proc parentage) is
recorded by the ``tracker`` fixture and killed by its recorded handle; nothing is killed by
pattern. The ``set`` process itself is our own ``Popen`` child.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from tests import schema_util
from tests.command_util import config_file, rule
from tests.hook_util import (
    children_of,
    hook,
    hook_dirs,
    log_events,
    read_json_file,
    state_dir,
    wait_exists,
    wait_for_event,
)
from tests.proc_util import Tracker, read_pid
from tests.test_check_process import env_for


def sleeper(pid_file: Path, seconds: int = 30) -> str:
    return f"echo $$ > {pid_file}; exec sleep {seconds}"


def config_for(tmp_path: Path, *hooks_: dict[str, object]) -> str:
    return config_file(
        tmp_path,
        {
            "policies": {"p": {"checks": [rule()], "state": "off"}},
            "hooks": {"post-state-change": list(hooks_)},
        },
    )


def start_set(tmp_path: Path, config: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-m", "gatectl", "set", "p", "shadow", "--actor", "human:ann"]
        + ["--config", config, "--json"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env_for(tmp_path),
    )


def track(tracker: Tracker, proc: subprocess.Popen[bytes], pid_file: Path) -> int:
    """Record the running hook and the watchdog beside it (children of the set process)."""
    tracker.track_child(proc.pid)
    tracker.expect_survivor(proc.pid)
    hook_pid = read_pid(pid_file)
    tracker.track_pid(hook_pid, cmdline_contains=b"sleep")
    tracker.expect_survivor(hook_pid)
    for pid in children_of(proc.pid):
        if pid != hook_pid:
            tracker.track_pid(pid)
            tracker.expect_survivor(pid)
    return hook_pid


def test_the_result_is_printed_and_pipes_close_while_the_awaited_hook_still_runs(
    tmp_path: Path, tracker: Tracker
) -> None:
    pid_file = tmp_path / "pid"
    proc = start_set(tmp_path, config_for(tmp_path, hook(sleeper(pid_file, 3))))
    assert proc.stdout and proc.stderr
    try:
        t0 = time.monotonic()
        out = proc.stdout.read()  # EOF: the caller's descriptors were pointed at /dev/null
        err = proc.stderr.read()
        to_eof = time.monotonic() - t0
        hook_pid = track(tracker, proc, pid_file)
        assert proc.poll() is None and tracker.alive(hook_pid)  # awaited: still running
        assert to_eof < 2.5 and err == b""
        doc = json.loads(out)
        schema_util.assert_valid("cli/set", doc)
        assert doc["changed"] is True
        assert proc.wait(timeout=15) == 0  # exits when the hook does
        assert tracker.wait_dead(hook_pid, 5.0)
    finally:
        proc.stdout.close()
        proc.stderr.close()
    assert hook_dirs(tmp_path) == [] and log_events(tmp_path) == []


def test_a_timeout_kills_the_hook_group_logs_it_and_keeps_exit_code_zero(
    tmp_path: Path, tracker: Tracker
) -> None:
    pid_file = tmp_path / "pid"
    proc = start_set(tmp_path, config_for(tmp_path, hook(sleeper(pid_file), timeout="1s")))
    assert proc.stdout and proc.stderr
    try:
        hook_pid = track(tracker, proc, pid_file)
        assert proc.wait(timeout=20) == 0
        out = proc.stdout.read()
    finally:
        proc.stdout.close()
        proc.stderr.close()
    assert json.loads(out)["changed"] is True
    assert tracker.wait_dead(hook_pid, 5.0)
    assert wait_for_event(tmp_path, "hook_failed")["data"] == {"index": 0, "reason": "timeout"}
    assert hook_dirs(tmp_path) == []


def test_sigterm_ends_the_hook_group_removes_the_directory_and_skips_the_rest(
    tmp_path: Path, tracker: Tracker
) -> None:
    first, second = tmp_path / "first.pid", tmp_path / "second.started"
    config = config_for(tmp_path, hook(sleeper(first)), hook(f"touch {second}; exec sleep 30"))
    proc = start_set(tmp_path, config)
    assert proc.stdout and proc.stderr
    try:
        hook_pid = track(tracker, proc, first)
        assert len(hook_dirs(tmp_path)) == 1
        proc.terminate()  # our own child, by its Popen handle
        assert proc.wait(timeout=15) == 0  # the result was final long before
        assert proc.stdout.read().count(b"\n") == 1
    finally:
        proc.stdout.close()
        proc.stderr.close()
    assert tracker.wait_dead(hook_pid, 5.0)
    assert hook_dirs(tmp_path) == [] and not second.exists()
    assert wait_for_event(tmp_path, "hook_failed")["data"]["reason"] == "terminated"


def test_sigkill_leaves_the_directory_and_the_watchdog_kills_the_hook(
    tmp_path: Path, tracker: Tracker
) -> None:
    pid_file = tmp_path / "pid"
    proc = start_set(tmp_path, config_for(tmp_path, hook(sleeper(pid_file))))
    assert proc.stdout and proc.stderr
    try:
        hook_pid = track(tracker, proc, pid_file)
        assert len(hook_dirs(tmp_path)) == 1
        proc.kill()
        proc.wait(timeout=10)
    finally:
        proc.stdout.close()
        proc.stderr.close()
    assert tracker.wait_dead(hook_pid, 10.0)  # the lifeline watchdog killed the group
    assert len(hook_dirs(tmp_path)) == 1  # left for reconcile


def test_an_async_hook_outlives_the_command_and_gets_the_payload(
    tmp_path: Path, tracker: Tracker
) -> None:
    out_file = tmp_path / "payload.json"
    pid_file = tmp_path / "pid"
    cmd = f"echo $$ > {pid_file}; cat > {out_file}; exec sleep 30"
    proc = start_set(tmp_path, config_for(tmp_path, hook(cmd, async_=True)))
    assert proc.stdout and proc.stderr
    try:
        assert proc.wait(timeout=15) == 0  # not held by the detached hook
    finally:
        proc.stdout.close()
        proc.stderr.close()
    wait_exists(pid_file)
    hook_pid = read_pid(pid_file)
    tracker.track_pid(hook_pid, cmdline_contains=b"sleep")
    tracker.expect_survivor(hook_pid)
    payload = read_json_file(out_file)
    schema_util.assert_valid("hooks/post-state-change", payload)
    assert tracker.alive(hook_pid) and state_dir(tmp_path).exists()
