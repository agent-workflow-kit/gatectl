"""``reconcile`` against real gatectl processes: it removes nothing of a live script check, agent
run or hook, and after each owner is SIGKILLed the next run cleans up what it left.

Everything is bounded: the children sleep (no polling loops or CPU work), readiness is a pid file
or a record the child itself wrote, and every wait has a deadline.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from gatectl import reconcile as reconcile_mod
from tests.agent_util import Fake, config
from tests.check_util import REPO, write_input
from tests.command_util import config_file, isolate, rule, script
from tests.hook_util import hooked
from tests.proc_util import Tracker, read_pid
from tests.reconcile_util import (
    base_config,
    log_events,
    reconcile,
    slot_rows,
    tmp_names,
)
from tests.test_check_process import env_for

SLEEP = 60


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


@pytest.fixture(autouse=True)
def tracked(monkeypatch: pytest.MonkeyPatch, tracker: Tracker) -> None:
    monkeypatch.setattr(
        reconcile_mod, "default_env", lambda: reconcile_mod.Env(gateway=tracker.gateway())
    )


def spawn_check(
    tmp_path: Path, tracker: Tracker, cfg: str, policy: str, data: dict[str, Any]
) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(  # noqa: S603 - our own interpreter and module
        [
            sys.executable,
            "-m",
            "gatectl",
            "check",
            policy,
            "--input",
            write_input(tmp_path, data),
            "--config",
            cfg,
        ],  # fmt: skip
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env_for(tmp_path),
    )
    tracker.track_child(proc.pid)
    return proc


def wait_for(what: str, probe: Any, timeout: float = 30.0) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        found = probe()
        if found:
            return found
        if time.monotonic() >= deadline:
            raise AssertionError(f"never happened: {what}")
        time.sleep(0.05)


def wrapper_of(fake: Fake) -> int | None:
    found = fake.records()
    return found[0]["wrapper_pid"] if found else None


def sleeper(pid_file: Path) -> str:
    return f"echo $$ > {pid_file}; exec sleep {SLEEP}"


def test_nothing_live_is_removed_and_after_a_sigkill_the_next_run_cleans_up(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    tracker: Tracker,
) -> None:
    fake = Fake(tmp_path, FAKE_CS_DELAY_EXEC=str(SLEEP))
    script_pid, hook_pid = tmp_path / "script.pid", tmp_path / "hook.pid"
    doc = config(fake)  # policy "p": one agent check
    doc["policies"] = {
        "a": doc["policies"]["p"],
        "s": {
            "checks": [script("s", argv=["/bin/sh", "-c", sleeper(script_pid)])],
            "timeout": f"{SLEEP + 30}s",
        },
        "r": {"checks": [rule()]},
    }
    doc["hooks"] = {
        "post-decision": [{"cmd": sleeper(hook_pid), "timeout": f"{SLEEP + 30}s", "async": False}]
    }
    cfg = config_file(tmp_path, doc)
    inputs = {"ci": "ok", "repo": REPO}

    script_check = spawn_check(tmp_path, tracker, cfg, "s", inputs)
    agent_check_proc = spawn_check(tmp_path, tracker, cfg, "a", inputs)
    rule_check = spawn_check(tmp_path, tracker, cfg, "r", {"ci": "ok"})
    assert rule_check.wait(timeout=30) == 0  # the decision is recorded; its hook now runs detached

    script_child = read_pid(script_pid)
    tracker.track_pid(script_child, cmdline_contains=b"sleep")
    wrapper = wait_for("the agent run reached exec", lambda: wrapper_of(fake))
    tracker.track_pid(wrapper, cmdline_contains=b"claude-session")
    running_hook = hooked(tracker, hook_pid)
    for pid in (script_child, wrapper):
        tracker.expect_survivor(pid)

    live_names = wait_for("three live directories", lambda: _three(state_dir))
    assert len(live_names) == 3
    assert len(slot_rows(state_dir)) == 1
    [session] = fake.records()

    for _ in range(4):  # run in a loop while all three are live
        code, result, _ = reconcile(tmp_path, capsys, config=base_config(fake.cmd))
        assert code == 0 and result["sessions_checked"] is True
        assert (
            result["tmp_removed"],
            result["slots_freed"],
            result["sessions_stopped"],
            result["sessions_forgotten"],
            result["overdue"],
        ) == (0, 0, 0, 0, 0)
        assert tmp_names(state_dir) == live_names
        assert [r["forgotten"] for r in fake.records()] == [False]
        assert tracker.alive(script_child) and tracker.alive(wrapper)
        assert tracker.alive(running_hook.hook) and tracker.alive(running_hook.supervisor)
    assert not [e for e in log_events(state_dir) if e["event"] == "reconcile"]

    script_check.kill()  # each owner is SIGKILLed by its own Popen handle or recorded pid
    agent_check_proc.kill()
    os.kill(running_hook.supervisor, 9)
    script_check.wait(timeout=10)
    agent_check_proc.wait(timeout=10)
    for pid in (script_child, wrapper, running_hook.hook, running_hook.supervisor):
        assert tracker.wait_dead(pid, 15.0)  # the lifeline watchdogs killed their groups

    code, result, _ = reconcile(tmp_path, capsys, config=base_config(fake.cmd))
    assert code == 0
    assert result["tmp_removed"] == 3 and result["slots_freed"] == 1
    assert result["sessions_forgotten"] == 1 and result["sessions_checked"] is True
    assert tmp_names(state_dir) == [] and slot_rows(state_dir) == []
    assert [r["forgotten"] for r in fake.records()] == [True] and session["id"]
    code, again, _ = reconcile(tmp_path, capsys, config=base_config(fake.cmd))
    assert code == 0 and again["tmp_removed"] == again["sessions_forgotten"] == 0


def _three(state_dir: Path) -> list[str] | None:
    names = tmp_names(state_dir)
    ready = len(names) == 3 and all((state_dir / "tmp" / n / "owner").exists() for n in names)
    return names if ready else None


def test_a_sigkill_of_gatectl_during_an_agent_run_leaves_no_session_and_no_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, tracker: Tracker
) -> None:
    fake = Fake(tmp_path, FAKE_CS_DELAY_EXEC=str(SLEEP))
    cfg = config_file(tmp_path, config(fake))
    proc = spawn_check(tmp_path, tracker, cfg, "p", {"ci": "ok", "repo": REPO})
    wrapper = wait_for("exec", lambda: wrapper_of(fake))
    tracker.track_pid(wrapper, cmdline_contains=b"claude-session")
    proc.kill()
    proc.wait(timeout=10)
    assert tracker.wait_dead(wrapper, 15.0)
    assert len(tmp_names(state_dir)) == 1 and len(slot_rows(state_dir)) == 1
    code, result, _ = reconcile(tmp_path, capsys, config=base_config(fake.cmd))
    assert code == 0
    assert (result["tmp_removed"], result["slots_freed"], result["sessions_forgotten"]) == (1, 1, 1)
    assert tmp_names(state_dir) == [] and fake.unforgotten() == []


def test_a_sigkill_while_start_is_allocating_leaves_a_session_only_its_label_finds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, tracker: Tracker
) -> None:
    """``start`` allocated the session and hangs: the slot row has no ``csession_id`` yet, so the
    label is the only handle; the pending run is stopped (cancelled) and then forgotten."""
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_START="hang_after_allocate", FAKE_CS_HANG_MAX="120")
    cfg = config_file(tmp_path, config(fake))
    proc = spawn_check(tmp_path, tracker, cfg, "p", {"ci": "ok", "repo": REPO})
    wait_for("the session was allocated", lambda: fake.records())
    proc.kill()
    proc.wait(timeout=10)
    [row] = slot_rows(state_dir)
    assert row[0] in tmp_names(state_dir)
    code, result, _ = reconcile(tmp_path, capsys, config=base_config(fake.cmd))
    assert code == 0
    assert (result["sessions_stopped"], result["sessions_forgotten"]) == (1, 1)
    assert (result["tmp_removed"], result["slots_freed"]) == (1, 1)
    assert tmp_names(state_dir) == [] and fake.unforgotten() == []


def test_a_second_concurrent_reconcile_reports_already_running_and_does_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, tracker: Tracker
) -> None:
    from tests.reconcile_util import add_slot, meta

    # The first run holds the lease while its session ``list`` hangs (its own 5 s bound ends it).
    slow = Fake(tmp_path, FAKE_CS_BEHAVIOR_LIST="hang", FAKE_CS_HANG_MAX="30")
    cfg = config_file(tmp_path, base_config(slow.cmd))
    first = subprocess.Popen(  # noqa: S603 - our own interpreter and module
        [sys.executable, "-m", "gatectl", "reconcile", "--json", "--config", cfg],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env_for(tmp_path),
    )
    tracker.track_child(first.pid)
    wait_for("the first run took the lease", lambda: meta(state_dir, "lease:reconcile"))
    add_slot(state_dir, live=False)  # something a second run would free if it did anything
    code, result, _ = reconcile(tmp_path, capsys, config=base_config(slow.cmd))
    assert code == 0 and result["already_running"] is True and result["slots_freed"] == 0
    assert len(slot_rows(state_dir)) == 1
    out, _ = first.communicate(timeout=30)
    assert first.returncode == 12 and b'"already_running":false' in out  # its list timed out
    assert meta(state_dir, "lease:reconcile") is None


def test_a_real_hook_directory_left_by_a_sigkilled_supervisor_is_swept(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    tracker: Tracker,
) -> None:
    hook_pid_file = tmp_path / "hook.pid"
    doc = base_config()
    doc["hooks"] = {
        "post-decision": [
            {"cmd": sleeper(hook_pid_file), "timeout": f"{SLEEP + 30}s", "async": False}
        ]
    }
    cfg = config_file(tmp_path, doc)
    check = spawn_check(tmp_path, tracker, cfg, "p", {"ci": "ok"})
    assert check.wait(timeout=30) == 0  # the decision is recorded; its hook runs detached
    running = hooked(tracker, hook_pid_file)

    [name] = wait_for("one hook directory", lambda: _hook_dirs(state_dir))
    directory = state_dir / "tmp" / name
    assert (directory / "owner").exists() and (directory / "payload.json").exists()
    locks = sorted(p.name for p in state_dir.rglob("hook-slot-*.lock"))
    assert locks  # the supervisor holds one concurrency slot

    os.kill(running.supervisor, 9)  # the exact recorded supervisor pid
    for pid in running.all():
        assert tracker.wait_dead(pid, 15.0)  # the lifeline watchdog killed the hook group
    assert directory.is_dir()  # SIGKILL ran no cleanup: the real producer's tree is left

    code, result, _ = reconcile(tmp_path, capsys, config=base_config())
    assert code == 0
    assert result["tmp_removed"] == 1
    assert not directory.exists() and tmp_names(state_dir) == []
    assert sorted(p.name for p in state_dir.rglob("hook-slot-*.lock")) == locks


def _hook_dirs(state_dir: Path) -> list[str] | None:
    names = [n for n in tmp_names(state_dir) if n.startswith("hook-") and ".lock" not in n]
    ready = len(names) == 1 and (state_dir / "tmp" / names[0] / "owner").exists()
    return names if ready else None
