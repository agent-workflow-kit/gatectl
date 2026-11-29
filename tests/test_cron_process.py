"""``gatectl cron`` end to end through the real gateway and the fake ``crontab`` program, plus the
guard that keeps every test away from the real one (tests/crontab_guard.py)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from gatectl.errors import FailedError
from gatectl.gateway import ChildSpec, Stdio, SubprocessGateway
from tests import crontab_guard, golden
from tests.command_util import CANARY, config_file, rule, run
from tests.command_util import isolate as _isolate
from tests.cron_util import PATH_LINE, PRUNE, RECONCILE, START, block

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


def test_the_fake_refuses_without_its_state_variable() -> None:
    env = {k: v for k, v in os.environ.items() if k != crontab_guard.STATE_VAR}
    done = subprocess.run(
        [str(FAKE), "-l"], env=env, capture_output=True, timeout=30, check=False
    )  # noqa: S603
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
