"""SIGTERM, SIGINT and SIGHUP during ``check`` (issue #35): the trap, script checks, agent runs.

Real processes: each test starts ``python -m gatectl check`` itself, waits on a sentinel file the
child writes (never a timer), and signals only the exact pid it started.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from gatectl import cli, engine, inputs, rules, signals, slots
from gatectl import store as store_mod
from tests.agent_util import Fake, agent_check, config
from tests.check_util import REPO, do_set, isolate, log_lines, rows, write_input
from tests.command_util import config_file, run
from tests.proc_util import Tracker, read_pid

PY = sys.executable
INPUT = {"ci": "ok", "repo": REPO}
SIGS = [signal.SIGTERM, signal.SIGINT, signal.SIGHUP]


# --- the trap itself ------------------------------------------------------------------------


def test_the_trap_records_only_the_first_signal_and_restores_the_handlers() -> None:
    before = {s: signal.getsignal(s) for s in signals.HANDLED}
    with signals.Trap() as trap:
        assert not trap.is_set()
        handler = signal.getsignal(signal.SIGTERM)
        handler(signal.SIGHUP, None)  # type: ignore[operator]
        handler(signal.SIGTERM, None)  # type: ignore[operator]
        assert trap.signum == signal.SIGHUP
        with pytest.raises(signals.Terminated) as caught:
            trap.checkpoint()
        assert caught.value.exit_code == 128 + signal.SIGHUP
    assert {s: signal.getsignal(s) for s in signals.HANDLED} == before


def test_terminated_is_not_an_exception() -> None:
    assert not issubclass(signals.Terminated, Exception)


# --- helpers --------------------------------------------------------------------------------


def env_for(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_STATE_HOME": str(home / "state"),
        "LC_ALL": "C",
    }


def sdir_of(tmp_path: Path) -> Path:
    return tmp_path / "home" / "state" / "gatectl"


def start(
    tmp_path: Path,
    tracker: Tracker,
    cfg: dict[str, Any],
    *extra: str,
    env: dict[str, str] | None = None,
) -> subprocess.Popen[bytes]:
    cfg_path = config_file(tmp_path, cfg)
    data = write_input(tmp_path, INPUT)
    proc = subprocess.Popen(  # noqa: S603 - our own interpreter and module
        [PY, "-m", "gatectl", "check", "p", "--input", data, "--config", cfg_path, *extra],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**env_for(tmp_path), **(env or {})},
    )
    tracker.track_child(proc.pid)
    return proc


def finish(proc: subprocess.Popen[bytes]) -> tuple[int, bytes, bytes]:
    out, err = proc.communicate(timeout=60)
    return proc.returncode, out, err


def tmp_entries(tmp_path: Path) -> list[str]:
    folder = sdir_of(tmp_path) / "tmp"
    return sorted(os.listdir(folder)) if folder.is_dir() else []


def assert_clean_stop(tmp_path: Path, code: int, out: bytes, err: bytes, sig: int) -> None:
    assert code == 128 + sig
    assert b"Traceback" not in err and b"KeyboardInterrupt" not in err
    assert out == b""
    assert rows(sdir_of(tmp_path), "SELECT * FROM decisions") == []
    assert tmp_entries(tmp_path) == []
    events = [e["event"] for e in log_lines(sdir_of(tmp_path))]
    assert events == ["terminated"]
    audit = sdir_of(tmp_path) / "audit.jsonl"
    lines = audit.read_text().splitlines() if audit.exists() else []
    assert [json.loads(x)["action"] for x in lines if '"decision"' in x] == []


# --- script checks --------------------------------------------------------------------------


@pytest.mark.parametrize("sig", SIGS)
@pytest.mark.parametrize("state", ["shadow", "enforced"])
def test_a_signal_during_a_script_check_stops_its_group_and_records_nothing(
    tmp_path: Path, tracker: Tracker, sig: int, state: str
) -> None:
    pidfile = tmp_path / "pid"
    gpid = tmp_path / "grandchild"
    script = tmp_path / "slow.py"
    script.write_text(
        textwrap.dedent(
            f"""
            import os, subprocess, sys, time
            kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
            open({str(gpid)!r}, "w").write(str(kid.pid))
            open({str(pidfile)!r}, "w").write(str(os.getpid()))
            time.sleep(120)
            """
        )
    )
    cfg = {
        "policies": {
            "p": {
                "timeout": "100s",
                "checks": [{"name": "s", "type": "script", "argv": [PY, str(script)]}],
            }
        }
    }
    if state == "enforced":
        done = subprocess.run(  # noqa: S603
            [PY, "-m", "gatectl", "set", "p", "enforced", "--actor", "human:ann", "--config",
             config_file(tmp_path, cfg)],
            capture_output=True, env=env_for(tmp_path), timeout=60, check=False,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
    proc = start(tmp_path, tracker, cfg)
    pid = read_pid(pidfile)
    kid = read_pid(gpid)
    tracker.track_pid(pid, cmdline_contains=b"slow.py")
    tracker.track_pid(kid, cmdline_contains=b"time.sleep")
    os.kill(proc.pid, sig)  # the exact pid we started
    code, out, err = finish(proc)
    assert_clean_stop(tmp_path, code, out, err, sig)
    assert tracker.wait_dead(pid, 10.0) and tracker.wait_dead(kid, 10.0)


# --- agent runs -----------------------------------------------------------------------------


def agent_cfg(fake: Fake) -> dict[str, Any]:
    return config(fake, checks=[agent_check(timeout="30s")])


def wait_for(predicate: Any, what: str, timeout: float = 30.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = predicate()
        if found:
            return found
        time.sleep(0.05)
    raise AssertionError(f"never saw {what}")


@pytest.mark.parametrize("sig", SIGS)
def test_a_signal_during_exec_cleans_up_the_session_the_slot_and_the_directory(
    tmp_path: Path, tracker: Tracker, sig: int
) -> None:
    fake = Fake(tmp_path, FAKE_CS_DELAY_EXEC="60")
    proc = start(tmp_path, tracker, agent_cfg(fake))
    records = wait_for(
        lambda: [r for r in fake.records() if r.get("wrapper_pid")], "the run reaching exec"
    )
    tracker.track_pid(records[0]["wrapper_pid"], cmdline_contains=b"claude-session")
    os.kill(proc.pid, sig)
    code, out, err = finish(proc)
    assert_clean_stop(tmp_path, code, out, err, sig)
    assert fake.unforgotten() == []
    assert rows(sdir_of(tmp_path), "SELECT * FROM agent_slots") == []
    assert rows(sdir_of(tmp_path), "SELECT * FROM agent_cache") == []
    assert tracker.wait_dead(records[0]["wrapper_pid"], 10.0)
    verbs = fake.verbs()
    assert "list" in verbs and "forget" in verbs


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_during_start_cleans_up_the_allocated_session(
    tmp_path: Path, tracker: Tracker, sig: int
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_START="hang_after_allocate", FAKE_CS_HANG_MAX="60")
    proc = start(tmp_path, tracker, agent_cfg(fake))
    wait_for(lambda: fake.records(), "the session being allocated")
    os.kill(proc.pid, sig)
    code, out, err = finish(proc)
    assert_clean_stop(tmp_path, code, out, err, sig)
    assert fake.unforgotten() == []
    assert rows(sdir_of(tmp_path), "SELECT * FROM agent_slots") == []
    assert "exec" not in fake.verbs()


def test_a_second_signal_during_the_cleanup_does_not_abort_it(
    tmp_path: Path, tracker: Tracker
) -> None:
    fake = Fake(
        tmp_path, FAKE_CS_DELAY_EXEC="60", FAKE_CS_BEHAVIOR_LIST="hang", FAKE_CS_HANG_MAX="3"
    )
    proc = start(tmp_path, tracker, agent_cfg(fake))
    wait_for(lambda: [r for r in fake.records() if r.get("wrapper_pid")], "exec")
    os.kill(proc.pid, signal.SIGTERM)
    wait_for(
        lambda: "list" in fake.verbs(), "the clean-up reaching list"
    )  # list hangs: in clean-up
    os.kill(proc.pid, signal.SIGTERM)
    os.kill(proc.pid, signal.SIGINT)
    code, out, err = finish(proc)
    assert code == 128 + signal.SIGTERM
    assert b"Traceback" not in err
    assert "forget" in fake.verbs()  # the clean-up went on to its later steps
    assert tmp_entries(tmp_path) == []
    assert rows(sdir_of(tmp_path), "SELECT * FROM agent_slots") == []


# --- validate --probe -----------------------------------------------------------------------


def test_a_signal_during_a_probe_stops_the_session_and_clears_the_marker(
    tmp_path: Path, tracker: Tracker, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = Fake(tmp_path, FAKE_CS_DELAY_EXEC="60")
    cfg = config(fake, checks=[agent_check(timeout="30s")])
    cfg_path = config_file(tmp_path, cfg)
    # an earlier marker that a failed probe must clear
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "home" / "state"))
    store = store_mod.open_store(create=True)
    assert store is not None
    with store:
        store.transact(
            lambda: store.execute(
                "INSERT INTO meta(key, value) VALUES('probe_ok_at', 'x'), ('probe_agent_hash', 'y')"
            )
        )
    proc = subprocess.Popen(  # noqa: S603
        [PY, "-m", "gatectl", "validate", "--probe", "--config", cfg_path, "--json"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env_for(tmp_path),
    )
    tracker.track_child(proc.pid)
    records = wait_for(
        lambda: [r for r in fake.records() if r.get("wrapper_pid")], "the probe reaching exec"
    )
    tracker.track_pid(records[0]["wrapper_pid"], cmdline_contains=b"claude-session")
    os.kill(proc.pid, signal.SIGTERM)
    code, out, err = finish(proc)
    assert code == 128 + signal.SIGTERM
    assert err == b"" and out == b""  # nothing printed, on stdout or stderr
    assert fake.unforgotten() == []
    assert rows(sdir_of(tmp_path), "SELECT * FROM agent_slots") == []
    assert rows(sdir_of(tmp_path), "SELECT key FROM meta WHERE key LIKE 'probe_%'") == []
    assert tmp_entries(tmp_path) == []
    assert [e["event"] for e in log_lines(sdir_of(tmp_path))] == ["terminated"]


# --- in process: seams ----------------------------------------------------------------------


def _fire(sig: int = signal.SIGTERM) -> None:
    """Deliver ``sig`` to the installed trap the way the interpreter would (no real signal)."""
    handler = signal.getsignal(sig)
    assert callable(handler)
    handler(sig, None)


def test_a_signal_between_checks_ends_the_run_with_no_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "ne", "value": "ok"}],
            "then": "deny"}  # fmt: skip
    cfg = config_file(tmp_path, {"policies": {"p": {"checks": [rule, {**rule, "name": "r2"}]}}})
    real = rules.run_rule
    calls: list[str] = []

    def once(check: Any, obj: Any) -> Any:
        calls.append(check.name)
        _fire(signal.SIGHUP)
        return real(check, obj)

    monkeypatch.setattr(rules, "run_rule", once)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert code == 128 + signal.SIGHUP and out == ""
    assert err == ""  # not a TTY: nothing human on stderr
    assert calls == ["r"]  # the second check never ran
    assert rows(sdir, "SELECT * FROM decisions") == []
    [event] = log_lines(sdir)
    assert (event["event"], event["policy"], event["data"]) == (
        "terminated",
        "p",
        {"signal": "SIGHUP"},
    )
    assert "decision_id" not in event


def test_the_terminated_line_goes_to_stderr_on_a_tty(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_stderr_is_tty", lambda: True)
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "exists"}], "then": "deny"}
    cfg = config_file(tmp_path, {"policies": {"p": {"checks": [rule]}}})
    real = rules.run_rule
    monkeypatch.setattr(rules, "run_rule", lambda *a: (_fire(signal.SIGHUP), real(*a))[1])
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert (code, out, err) == (128 + signal.SIGHUP, "", "gatectl: terminated by SIGHUP\n")


def test_quiet_silences_the_stderr_line_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_stderr_is_tty", lambda: True)
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "exists"}], "then": "deny"}
    cfg = config_file(tmp_path, {"policies": {"p": {"checks": [rule]}}})
    real = rules.run_rule
    monkeypatch.setattr(rules, "run_rule", lambda *a: (_fire(), real(*a))[1])
    code, out, err = run(
        capsys, ["check", "p", "--quiet", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert (code, out, err) == (128 + signal.SIGTERM, "", "")


def test_the_handlers_are_restored_after_a_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    isolate(monkeypatch, tmp_path)
    before = {s: signal.getsignal(s) for s in signals.HANDLED}
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "exists"}], "then": "deny"}
    cfg = config_file(tmp_path, {"policies": {"p": {"checks": [rule]}}})
    run(capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)])
    assert {s: signal.getsignal(s) for s in signals.HANDLED} == before


def test_an_interrupt_before_the_checks_is_exit_130_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    isolate(monkeypatch, tmp_path)
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "exists"}], "then": "deny"}
    cfg = config_file(tmp_path, {"policies": {"p": {"checks": [rule]}}})

    def boom(*_: Any, **__: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(inputs, "read_input", boom)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert (code, out, err) == (130, "", "")
    assert "Traceback" not in err


def test_the_session_passes_cancel_to_start_status_and_exec_but_not_to_the_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gatectl import agent  # noqa: PLC0415

    fake = Fake(tmp_path)
    seen: list[tuple[str, bool]] = []
    real = agent.runner.run_process

    def spy(gw: Any, spec: Any, **kw: Any) -> Any:
        verb = next(
            a for a in spec.argv if a in ("start", "exec", "status", "list", "stop", "forget")
        )
        seen.append((verb, kw.get("cancel") is not None))
        return real(gw, spec, **kw)

    monkeypatch.setattr(agent.runner, "run_process", spy)
    from tests.agent_util import FAST  # noqa: PLC0415

    sdir = isolate(monkeypatch, tmp_path)
    cfg = config(fake)
    config_path = config_file(tmp_path, cfg)
    monkeypatch.setattr(engine, "default_env", lambda: engine.Env(limits=FAST))
    from gatectl.cli import main as cli_main  # noqa: PLC0415

    cli_main(["check", "p", "--config", config_path, "--input", write_input(tmp_path, INPUT)])
    by_verb = dict(seen)
    assert by_verb["start"] and by_verb["exec"] and by_verb["status"]
    assert not any(flag for verb, flag in seen if verb in ("list", "stop", "forget"))
    assert sdir.exists()


# --- in process: the window after the decision, and the other review items -------------------


@pytest.fixture
def outside_handlers() -> Any:
    saved = {s: signal.getsignal(s) for s in SIGS}

    def stop(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    for sig in SIGS:
        signal.signal(sig, stop)
    yield
    for sig, handler in saved.items():
        signal.signal(sig, handler)


def _shadow_deny(
    tmp_path: Path, state: str | None = None, capsys: pytest.CaptureFixture[str] | None = None
) -> str:
    rule = {"name": "r", "type": "rule", "when": [{"path": "ci", "op": "exists"}], "then": "deny"}
    path = config_file(tmp_path, {"policies": {"p": {"checks": [rule]}}})
    if state is not None:
        assert capsys is not None
        do_set(capsys, path, "p", state)
    return path


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_after_the_commit_before_the_print_changes_nothing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    outside_handlers: None,
    sig: int,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path)
    real_emit = cli._emit

    def late(result: Any, *, json_mode: bool) -> int:
        _fire(sig)
        return real_emit(result, json_mode=json_mode)

    monkeypatch.setattr(cli, "_emit", late)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    doc = json.loads(out)
    assert code == 0 and doc["decision"] == "deny" and doc["shadow"] is True
    assert len(rows(sdir, "SELECT id FROM decisions WHERE id = ?", doc["decision_id"])) == 1
    assert "terminated" not in [e["event"] for e in log_lines(sdir)]


def test_a_signal_during_after_detach_changes_nothing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    outside_handlers: None,
) -> None:
    isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path)
    monkeypatch.setattr(
        engine,
        "_post_decision",
        lambda *a: lambda: _fire(signal.SIGTERM),  # noqa: ARG005
    )
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert code == 0 and json.loads(out)["decision"] == "deny"


def test_a_second_signal_while_the_terminated_line_is_written_keeps_the_first_exit_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    outside_handlers: None,
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_stderr_is_tty", lambda: True)
    cfg = _shadow_deny(tmp_path)
    real_rule, real_write = rules.run_rule, cli._write
    monkeypatch.setattr(rules, "run_rule", lambda *a: (_fire(signal.SIGHUP), real_rule(*a))[1])

    def write(stream: Any, text: str) -> Any:
        if "terminated" in text:
            _fire(signal.SIGINT)
        return real_write(stream, text)

    monkeypatch.setattr(cli, "_write", write)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert code == 128 + signal.SIGHUP and out == ""
    assert "Traceback" not in err and "terminated by SIGHUP" in err


@pytest.mark.parametrize("state", [None, "enforced"])
def test_an_error_after_the_commit_is_not_turned_into_a_termination(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    outside_handlers: None,
    state: str | None,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path, state, capsys)
    committed = {"yes": False}
    real_transact = store_mod.Store.transact

    def transact(self: Any, body: Any, *a: Any, **k: Any) -> Any:
        got = real_transact(self, body, *a, **k)
        committed["yes"] = True
        _fire(signal.SIGTERM)
        return got

    def changed(*_a: Any, **_k: Any) -> bool:
        if committed["yes"]:
            raise RuntimeError("after the commit")
        return False

    monkeypatch.setattr(store_mod.Store, "transact", transact)
    monkeypatch.setattr(engine, "_changed", changed)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert len(rows(sdir, "SELECT id FROM decisions")) == 1  # the decision stands
    assert code != 128 + signal.SIGTERM
    if state is None:  # shadow: the normal failure answer, exit 0, with the would-be decision
        assert code == 0 and json.loads(out)["error"]["code"] == "internal"
    else:
        assert code == 1
    assert "terminated" not in [e["event"] for e in log_lines(sdir)]


def test_an_exception_with_a_signal_pending_is_a_termination(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path)

    def broken(_run: Any) -> Any:
        _fire(signal.SIGINT)
        raise RuntimeError("while stopping")

    monkeypatch.setattr(engine, "_decide", broken)
    code, out, err = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert (code, out) == (128 + signal.SIGINT, "")
    assert rows(sdir, "SELECT * FROM decisions") == []
    assert [e["event"] for e in log_lines(sdir)] == ["terminated"]


def test_a_signal_inside_the_record_checkpoint_leaves_no_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path)
    real = store_mod.Store.transact

    def transact(self: Any, body: Any, *a: Any, **k: Any) -> Any:
        def fired() -> Any:
            _fire(signal.SIGTERM)  # arrives just before the body's own checkpoint
            return body()

        return real(self, fired, *a, **k)

    monkeypatch.setattr(store_mod.Store, "transact", transact)
    code, out, _ = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert (code, out) == (128 + signal.SIGTERM, "")
    assert rows(sdir, "SELECT * FROM decisions") == []


def test_a_signal_after_the_record_checkpoint_still_commits_with_the_decisions_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    cfg = _shadow_deny(tmp_path, "enforced", capsys)
    real = store_mod.Store.insert_decision

    def insert(self: Any, row: Any) -> Any:
        _fire(signal.SIGTERM)  # after the checkpoint, inside the transaction
        return real(self, row)

    monkeypatch.setattr(store_mod.Store, "insert_decision", insert)
    code, out, _ = run(
        capsys, ["check", "p", "--config", cfg, "--input", write_input(tmp_path, INPUT)]
    )
    assert code == 11 and json.loads(out)["decision"] == "deny"
    assert len(rows(sdir, "SELECT id FROM decisions")) == 1


def test_the_slot_wait_stops_at_a_cancel(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(slots, "try_acquire", lambda *a, **k: None)
    sleeps: list[float] = []
    cancelled = iter([False, False, True])
    got = slots.wait_for_slot(
        None,  # type: ignore[arg-type]
        decision_id="gd-x",
        max_parallel=1,
        expires_at=None,  # type: ignore[arg-type]
        launch_window=lambda: 100.0,
        min_start_budget=1.0,
        sleep=sleeps.append,
        cancel=lambda: next(cancelled),
    )
    assert got is None and len(sleeps) == 2  # it polled twice, then the cancel ended it


def test_the_slot_wait_without_a_cancel_polls_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(slots, "try_acquire", lambda *a, **k: None)
    sleeps: list[float] = []
    got = slots.wait_for_slot(
        None,  # type: ignore[arg-type]
        decision_id="gd-x",
        max_parallel=1,
        expires_at=None,  # type: ignore[arg-type]
        launch_window=lambda: 100.0,
        min_start_budget=1.0,
        sleep=sleeps.append,
        max_wait=0.0,
        cancel=None,
    )
    assert got is None and sleeps == []


def test_a_probe_that_cannot_clear_its_marker_says_so_in_the_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from gatectl import probe  # noqa: PLC0415

    sdir = isolate(monkeypatch, tmp_path)
    fake = Fake(tmp_path)
    cfg = config_file(tmp_path, config(fake, checks=[agent_check(timeout="30s")]))

    def attempt(*_a: Any, **_k: Any) -> Any:
        _fire(signal.SIGTERM)
        return probe.ProbeResult(None, None, None, False, "x")

    monkeypatch.setattr(probe, "_attempt", attempt)
    monkeypatch.setattr(probe, "_clear_marker", lambda _store: False)
    code, out, err = run(capsys, ["validate", "--probe", "--config", cfg, "--json"])
    assert (code, out, err) == (128 + signal.SIGTERM, "", "")
    [event] = log_lines(sdir)
    assert event["event"] == "terminated"
    assert event["data"] == {
        "signal": "SIGTERM",
        "command": "validate --probe",
        "marker_cleared": False,
    }


def test_a_probe_that_clears_its_marker_does_not_flag_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from gatectl import probe  # noqa: PLC0415

    sdir = isolate(monkeypatch, tmp_path)
    fake = Fake(tmp_path)
    cfg = config_file(tmp_path, config(fake, checks=[agent_check(timeout="30s")]))

    def attempt(*_a: Any, **_k: Any) -> Any:
        _fire(signal.SIGTERM)
        return probe.ProbeResult(None, None, None, False, "x")

    monkeypatch.setattr(probe, "_attempt", attempt)
    run(capsys, ["validate", "--probe", "--config", cfg, "--json"])
    [event] = log_lines(sdir)
    assert event["data"] == {"signal": "SIGTERM", "command": "validate --probe"}


def test_a_signal_pending_on_the_holder_stops_the_awaited_hooks_but_not_the_detached_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outside_handlers: None
) -> None:
    from gatectl import posthooks  # noqa: PLC0415
    from gatectl.config_models import HookEntry  # noqa: PLC0415

    isolate(monkeypatch, tmp_path)
    ran = tmp_path / "awaited-ran"
    started: list[Any] = []

    def entry(cmd: str, async_: bool) -> HookEntry:
        return HookEntry.model_validate({"cmd": cmd, "timeout": "10s", "async": async_})

    planned = posthooks.state_change_event(
        [entry("true", True), entry(f"touch {ran}", False)],
        policy="p",
        scope="*",
        state="shadow",
        previous_state="off",
        cause="set",
        actor="human:x",
        decision_id=None,
    )
    monkeypatch.setattr(
        posthooks.hooks,
        "start_detached",
        lambda *a, **k: started.append(a[1]),  # noqa: ARG005
    )
    action = posthooks.fire([planned])
    assert action is not None
    with signals.holding(), contextlib.ExitStack() as local:
        signals.install(local)
        _fire(signal.SIGTERM)  # arrives after the held trap is installed, before after_detach
        action()
    assert len(started) == 1  # the detached supervisor is still started
    assert not ran.exists()  # the awaited hook never ran


def test_a_probe_stopped_on_a_tty_writes_only_the_terminated_line_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from gatectl import probe  # noqa: PLC0415

    isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "_stderr_is_tty", lambda: True)
    fake = Fake(tmp_path)
    cfg = config_file(tmp_path, config(fake, checks=[agent_check(timeout="30s")]))

    def attempt(*_a: Any, **_k: Any) -> Any:
        _fire(signal.SIGTERM)
        return probe.ProbeResult(None, None, None, False, "x")

    monkeypatch.setattr(probe, "_attempt", attempt)
    code, out, err = run(capsys, ["validate", "--probe", "--config", cfg, "--json"])
    assert (code, out, err) == (128 + signal.SIGTERM, "", "gatectl: terminated by SIGTERM\n")
