"""``gatectl cron`` end to end through the real gateway and the fake ``crontab`` program, plus the
guard that keeps every test away from the real one (tests/crontab_guard.py)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from gatectl import cron
from gatectl.errors import FailedError
from gatectl.gateway import Child, ChildSpec, Stdio, SubprocessGateway
from tests import crontab_guard, golden
from tests.command_util import CANARY, config_file, rule, run
from tests.command_util import isolate as _isolate
from tests.cron_util import PATH_LINE, PRUNE, RECONCILE, START, block
from tests.cron_util import context as cron_context
from tests.proc_util import Tracker, read_pid

FAKE = crontab_guard.FAKE_DIR / "crontab"


def isolate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """``command_util.isolate`` drops every GATECTL_* variable, the fake's state one included."""
    state = os.environ[crontab_guard.STATE_VAR]
    result = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv(crontab_guard.STATE_VAR, state)
    return result


def calls(state: Path) -> list[list[str]]:
    path = Path(str(state) + ".calls")
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text().splitlines()]


# --- the guard ---------------------------------------------------------------------------


def _spec(program: str, env: dict[str, str] | None = None) -> ChildSpec:
    return ChildSpec(
        (program, "-l"), stdin=Stdio.DEVNULL, stdout=Stdio.PIPE, stderr=Stdio.PIPE, env=env
    )


def test_a_bare_crontab_resolves_to_the_fake_on_path() -> None:
    first = os.environ["PATH"].split(os.pathsep)[0]
    assert Path(first) == crontab_guard.FAKE_DIR
    assert crontab_guard.is_fake(_spec("crontab"))


def test_the_real_crontab_is_refused_at_the_gateway() -> None:
    # The refusal is a BaseException no `except Exception` can swallow, and the autouse fixture
    # fails any test that left an attempt recorded; this probe clears its own two on purpose.
    with pytest.raises(crontab_guard.RealCrontabTouched):
        SubprocessGateway().start(_spec("/usr/bin/crontab"))
    with pytest.raises(crontab_guard.RealCrontabTouched):
        SubprocessGateway().start(_spec("crontab", env={"PATH": "/usr/bin:/bin"}))
    assert crontab_guard.ATTEMPTS == ["/usr/bin/crontab", "crontab"]
    crontab_guard.ATTEMPTS.clear()


def test_the_guard_is_installed_on_every_test() -> None:
    assert SubprocessGateway.start.__qualname__.endswith("guarded_start.<locals>.start")


def _real_crontab_dir(tmp_path: Path) -> Path:
    """A directory holding an executable named crontab that is not the fake."""
    real = tmp_path / "realbin"
    real.mkdir()
    program = real / "crontab"
    program.write_text("#!/bin/sh\nexit 0\n")
    program.chmod(0o755)
    return real


def _fake_first(real: Path) -> str:
    return f"{crontab_guard.FAKE_DIR}{os.pathsep}{real}"


def _guard_spec(argv: tuple[str, ...], env: dict[str, str] | None) -> ChildSpec:
    return ChildSpec(argv, stdin=Stdio.DEVNULL, stdout=Stdio.PIPE, stderr=Stdio.PIPE, env=env)


def test_the_guard_uses_the_default_path_when_the_env_has_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(os, "defpath", str(_real_crontab_dir(tmp_path)))
    assert not crontab_guard.is_fake(_spec("crontab", env={}))


def test_the_guard_accepts_an_env_whose_search_finds_nothing(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    for path in ("", str(empty), "relative/dir"):
        assert crontab_guard.is_fake(_spec("crontab", env={"PATH": path}))


def test_the_guard_ignores_empty_and_relative_path_entries(tmp_path: Path) -> None:
    real = _real_crontab_dir(tmp_path)
    env = {"PATH": f":relative:{real}"}
    assert not crontab_guard.is_fake(_spec("crontab", env=env))
    assert crontab_guard.is_fake(_spec("crontab", env={"PATH": _fake_first(real)}))


def test_the_guard_refuses_a_crontab_behind_a_wrapper(tmp_path: Path) -> None:
    real = _real_crontab_dir(tmp_path)
    bad = {"PATH": f"{real}{os.pathsep}/usr/bin"}
    good = {"PATH": _fake_first(real)}
    wrapped = ("env", "crontab", "-l")
    assert not crontab_guard.is_fake(_guard_spec(wrapped, bad))
    assert crontab_guard.is_fake(_guard_spec(wrapped, good))
    assert not crontab_guard.is_fake(_guard_spec(("nice", f"{real}/crontab", "-l"), good))


def test_the_guard_refuses_a_shell_command_that_names_crontab(tmp_path: Path) -> None:
    real = _real_crontab_dir(tmp_path)
    bad = {"PATH": f"{real}{os.pathsep}/usr/bin"}
    good = {"PATH": _fake_first(real)}
    for script in ("crontab -l", "echo x; crontab -", f"{real}/crontab -l"):
        assert not crontab_guard.is_fake(_guard_spec(("sh", "-c", script), bad)), script
    assert crontab_guard.is_fake(_guard_spec(("sh", "-c", "crontab -l"), good))
    assert crontab_guard.is_fake(_guard_spec(("sh", "-c", "echo mycrontabs"), bad))


def test_the_gateway_refuses_a_wrapped_real_crontab(tmp_path: Path) -> None:
    real = _real_crontab_dir(tmp_path)
    spec = _guard_spec(("env", "crontab", "-l"), {"PATH": str(real)})
    with pytest.raises(crontab_guard.RealCrontabTouched):
        SubprocessGateway().start(spec)
    crontab_guard.ATTEMPTS.clear()


def test_the_fake_refuses_without_its_state_variable() -> None:
    env = {k: v for k, v in os.environ.items() if k != crontab_guard.STATE_VAR}
    done = subprocess.run([str(FAKE), "-l"], env=env, capture_output=True, timeout=30, check=False)  # noqa: S603
    assert done.returncode == 97
    assert b"REFUSED" in done.stderr


# --- through main() ----------------------------------------------------------------------


def test_the_golden_dry_run_is_printed_byte_for_byte(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("HOME", "/home/example")
    monkeypatch.delenv("XDG_STATE_HOME")
    code, out, err = run(capsys, ["cron", "install", "--dry-run", "--json"])
    assert (code, err) == (0, ""), out
    golden.assert_output("cron", out)
    assert [c for c in calls(crontab_only_fake) if c != ["-l"]] == []
    assert not crontab_only_fake.exists()


def test_install_then_uninstall_through_the_real_gateway(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
) -> None:
    state = isolate(monkeypatch, tmp_path)
    home = str(tmp_path / "home")
    xdg = str(tmp_path / "home" / "state")
    crontab_only_fake.write_bytes(b"MAILTO=me\n")
    assert run(capsys, ["cron", "install", "--json"])[0] == 0
    expected = [
        "MAILTO=me",
        START,
        f"PATH={home}/.local/bin:/usr/local/bin:/usr/bin:/bin",
        f"XDG_STATE_HOME={xdg}",
        RECONCILE,
        PRUNE,
        "# gatectl managed end",
        "",
    ]
    assert crontab_only_fake.read_text().split("\n") == expected
    assert run(capsys, ["cron", "install", "--json"])[0] == 0
    assert crontab_only_fake.read_text().split("\n") == expected
    assert calls(crontab_only_fake).count(["-"]) == 1
    code, out, _ = run(capsys, ["cron", "uninstall"])
    assert (code, out) == (0, "cron uninstall: removed the block\n")
    assert crontab_only_fake.read_text() == "MAILTO=me\n"
    events = [json.loads(x) for x in (state / "log.jsonl").read_text().splitlines()]
    assert [e["data"]["changed"] for e in events] == [True, False, True]


def test_a_malformed_block_exits_12_through_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
) -> None:
    isolate(monkeypatch, tmp_path)
    crontab_only_fake.write_bytes(f"{START}\nx\n".encode())
    code, out, err = run(capsys, ["cron", "install", "--json"])
    assert code == 12
    assert json.loads(out)["error"]["code"] == "failed"
    assert crontab_only_fake.read_bytes() == f"{START}\nx\n".encode()
    assert "x\n" not in err


@pytest.mark.parametrize("mode", ["list", "write"])
def test_a_failing_crontab_exits_12_and_never_echoes_its_message(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
    mode: str,
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("GATECTL_FAKE_CRONTAB_FAIL", mode)
    code, out, err = run(capsys, ["cron", "install", "--json"])
    assert code == 12
    assert "SECRET-CANARY" not in out + err
    assert not crontab_only_fake.exists()


def test_an_unsafe_home_exits_2_through_main_and_touches_nothing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("HOME", "/home/a\n* * * * * touch /tmp/pwn")
    code, out, err = run(capsys, ["cron", "install", "--json"])
    assert code == 2
    assert "pwn" not in out + err
    assert calls(crontab_only_fake) == []


def test_a_missing_crontab_program_exits_12(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    code, out, err = run(capsys, ["cron", "install", "--json"])
    assert code == 12
    assert str(tmp_path) not in out + err


# --- me.name -----------------------------------------------------------------------------

HOSTILE = f"{CANARY}\x1b]0;x\x07‮\x00\n" + "y" * 500


@pytest.mark.parametrize("name", [HOSTILE, "a b", "", "‮⁦", "x" * 1000])
def test_a_hostile_me_name_never_reaches_output_log_or_audit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
    name: str,
) -> None:
    state = isolate(monkeypatch, tmp_path)
    path = config_file(tmp_path, {"me": {"name": name}, "policies": {"p": {"checks": [rule()]}}})
    code, out, err = run(capsys, ["cron", "install", "--json", "--config", path])
    if len(name) > 1024:  # the config loader rejects a huge name (exit 2): still no echo
        assert code == 2
    else:
        assert code == 0, err
    texts = [out, err, crontab_only_fake.read_text() if crontab_only_fake.exists() else ""]
    for file in ("log.jsonl", "audit.jsonl"):
        if (state / file).exists():
            texts.append((state / file).read_text())
    for text in texts:
        assert CANARY not in text
        assert "\x1b" not in text and "‮" not in text and "\x00" not in text
    assert not (state / "audit.jsonl").exists()  # cron is not an audited action


def test_the_helper_block_matches_the_guarded_install() -> None:
    assert block()[1] == PATH_LINE
    assert FailedError.exit_code == 12


# --- round-1 review fixes ------------------------------------------------------------------


def test_uninstalling_a_table_that_is_only_the_block_writes_an_empty_table_with_dash(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    crontab_only_fake: Path,
) -> None:
    isolate(monkeypatch, tmp_path)
    crontab_only_fake.write_text("\n".join(block()) + "\n")
    assert run(capsys, ["cron", "uninstall"])[0] == 0
    assert crontab_only_fake.read_bytes() == b""
    assert calls(crontab_only_fake) == [["-l"], ["-"]]  # never `crontab -r`


class _WaitsForTheSentinel:
    """The real gateway; start() returns only once the hung fake wrote its pid file, and the
    pid is recorded for the tracker, so the timeout clock starts after the program is running."""

    def __init__(self, state: Path, tracker: Tracker) -> None:
        self.state = state
        self.tracker = tracker
        self.pid: int | None = None

    def start(self, spec: ChildSpec) -> Child:
        child = SubprocessGateway().start(spec)
        self.tracker.track_child(child.pid)
        self.pid = read_pid(Path(str(self.state) + ".pid"))
        assert self.pid == child.pid
        return child


@pytest.mark.parametrize("seed", [None, b"mine\n"])
def test_a_hung_crontab_through_the_real_gateway_is_killed_and_the_table_is_kept(
    monkeypatch: pytest.MonkeyPatch,
    crontab_only_fake: Path,
    tracker: Tracker,
    seed: bytes | None,
) -> None:
    monkeypatch.setenv("GATECTL_FAKE_CRONTAB_FAIL", "hang")
    if seed is not None:
        crontab_only_fake.write_bytes(seed)
    gateway = _WaitsForTheSentinel(crontab_only_fake, tracker)
    with pytest.raises(FailedError) as info:
        cron.run(
            cron_context("install"),
            cron.Env(gateway=gateway, environ={"HOME": "/home/example"}, timeout=0.5),
        )
    assert info.value.exit_code == 12
    assert gateway.pid is not None
    assert tracker.wait_dead(gateway.pid)
    if seed is None:
        assert not crontab_only_fake.exists()
    else:
        assert crontab_only_fake.read_bytes() == seed


def test_the_guard_refuses_a_crontab_run_with_a_path_assignment(tmp_path: Path) -> None:
    good = {"PATH": _fake_first(_real_crontab_dir(tmp_path))}
    for argv in (
        ("env", "PATH=/x", "crontab", "-l"),
        ("env", "-i", "PATH=/usr/bin:/bin", "crontab", "-"),
        ("sh", "-c", "PATH=/x crontab -l"),
        ("sh", "-c", "echo x; PATH=/x:$PATH crontab -"),
    ):
        assert not crontab_guard.is_fake(_guard_spec(argv, good)), argv
    assert crontab_guard.is_fake(_guard_spec(("env", "FOO=bar", "crontab", "-l"), good))
    assert crontab_guard.is_fake(_guard_spec(("env", "PATH=/x", "true"), good))


def test_a_hung_write_through_the_real_gateway_is_killed_and_the_table_is_kept(
    monkeypatch: pytest.MonkeyPatch,
    crontab_only_fake: Path,
    tracker: Tracker,
) -> None:
    monkeypatch.setenv("GATECTL_FAKE_CRONTAB_FAIL", "hang-write")
    crontab_only_fake.write_bytes(b"mine\n")
    gateway = _WaitsForTheSentinel(crontab_only_fake, tracker)
    original = gateway.start

    def start(spec: ChildSpec) -> Child:
        if spec.argv[-1] == "-l":  # the read is not the hang: no sentinel is written for it
            child = SubprocessGateway().start(spec)
            tracker.track_child(child.pid)
            return child
        return original(spec)

    gateway.start = start  # type: ignore[method-assign]
    with pytest.raises(FailedError) as info:
        cron.run(
            cron_context("install"),
            cron.Env(gateway=gateway, environ={"HOME": "/home/example"}, timeout=0.5),
        )
    assert info.value.exit_code == 12
    assert "the old table may still be in place" in str(info.value)
    assert gateway.pid is not None
    assert tracker.wait_dead(gateway.pid)
    assert crontab_only_fake.read_bytes() == b"mine\n"
