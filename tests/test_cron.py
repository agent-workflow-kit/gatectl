"""``gatectl cron install|uninstall`` against an in-memory crontab (the fake gateway)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gatectl import cron
from gatectl.errors import FailedError, UsageError
from tests import schema_util
from tests.cron_util import (
    END,
    HOME,
    PATH_LINE,
    PRUNE,
    RECONCILE,
    START,
    FakeCrontab,
    block,
    context,
    environ,
    run,
)
from tests.fake_gateway import FakeResult

BLOCK = "\n".join(block()) + "\n"
BLOCK_XDG = "\n".join(block(xdg="/x/state")) + "\n"


def table(fake: FakeCrontab) -> str:
    raw = fake.table()
    assert raw is not None
    return raw.decode("utf-8", "surrogateescape")


# --- the block ---------------------------------------------------------------------------


def test_install_into_no_crontab_writes_exactly_the_block() -> None:
    fake = FakeCrontab()
    result = run(fake, "install")
    assert table(fake) == BLOCK
    assert result.payload == {
        "action": "install",
        "dry_run": False,
        "changed": True,
        "entries": [PATH_LINE, RECONCILE, PRUNE],
    }
    assert result.exit_code == 0


def test_the_block_is_these_bytes_for_awkit() -> None:
    """awkit's `cron install` expects this block byte for byte (interface.md, cron)."""
    fake = FakeCrontab()
    run(fake, "install")
    assert fake.table() == (
        b"# gatectl managed\n"
        b"PATH=/home/example/.local/bin:/usr/local/bin:/usr/bin:/bin\n"
        b"*/15 * * * * gatectl reconcile --quiet\n"
        b"17 3 * * * gatectl prune --quiet\n"
        b"# gatectl managed end\n"
    )


def test_an_absolute_xdg_state_home_gets_a_line_after_path() -> None:
    fake = FakeCrontab()
    result = run(fake, "install", env=environ(XDG_STATE_HOME="/x/state"))
    assert table(fake) == BLOCK_XDG
    assert result.payload["entries"][:3] == [PATH_LINE, "XDG_STATE_HOME=/x/state", RECONCILE]


@pytest.mark.parametrize("value", ["", "relative/state", "state"])
def test_an_xdg_value_gatectl_would_ignore_gets_no_line(value: str) -> None:
    fake = FakeCrontab()
    run(fake, "install", env=environ(XDG_STATE_HOME=value))
    assert table(fake) == BLOCK  # state_dir() ignores empty and relative values too


def test_install_replaces_a_stale_block_in_place() -> None:
    old = f"a\n{START}\nPATH=/old\n* * * * * old\n{END}\nb\n"
    fake = FakeCrontab(old.encode())
    result = run(fake, "install")
    assert table(fake) == f"a\n{BLOCK}b\n"
    assert result.payload["changed"] is True


def test_install_twice_leaves_one_block_and_writes_once() -> None:
    fake = FakeCrontab(b"MAILTO=me\n0 1 * * * mine\n")
    run(fake, "install")
    second = run(fake, "install")
    assert table(fake) == f"MAILTO=me\n0 1 * * * mine\n{BLOCK}"
    assert table(fake).split("\n").count(START) == 1
    assert second.payload["changed"] is False
    assert fake.writes == 1  # the second run found the table current and wrote nothing


def test_install_changes_xdg_when_the_environment_changes() -> None:
    fake = FakeCrontab()
    run(fake, "install")
    again = run(fake, "install", env=environ(XDG_STATE_HOME="/x/state"))
    assert again.payload["changed"] is True
    assert table(fake) == BLOCK_XDG


def test_other_lines_stay_byte_for_byte() -> None:
    odd = "# keep me  \r\n\t * * * * * x\r\nno trailing newline"
    fake = FakeCrontab(odd.encode())
    run(fake, "install")
    assert table(fake) == f"{odd}\n{BLOCK}"
    run(fake, "uninstall")
    assert table(fake) == f"{odd}\n"


def test_non_utf8_bytes_elsewhere_survive() -> None:
    fake = FakeCrontab(b"# caf\xe9 \xff\n")
    run(fake, "install")
    assert fake.table() == b"# caf\xe9 \xff\n" + BLOCK.encode()
    run(fake, "uninstall")
    assert fake.table() == b"# caf\xe9 \xff\n"


# --- uninstall ---------------------------------------------------------------------------


def test_uninstall_removes_only_the_block() -> None:
    fake = FakeCrontab(f"a\n{BLOCK}b\n".encode())
    result = run(fake, "uninstall")
    assert table(fake) == "a\nb\n"
    assert result.payload == {
        "action": "uninstall",
        "dry_run": False,
        "changed": True,
        "entries": [],
    }


def test_uninstall_keeps_the_newline_before_an_unterminated_block() -> None:
    fake = FakeCrontab(b"a\n# gatectl managed\nPATH=/x\n# gatectl managed end")
    run(fake, "uninstall")
    assert fake.table() == b"a\n"


def test_uninstall_of_a_block_alone_leaves_an_empty_table() -> None:
    fake = FakeCrontab(BLOCK.encode())
    run(fake, "uninstall")
    assert fake.table() == b""


@pytest.mark.parametrize("content", [None, b"", b"0 1 * * * mine\n"])
def test_uninstall_without_a_block_is_a_no_op(content: bytes | None) -> None:
    fake = FakeCrontab(content)
    result = run(fake, "uninstall")
    assert result.exit_code == 0
    assert result.payload["changed"] is False
    assert fake.writes == 0


# --- dry run -----------------------------------------------------------------------------


def test_dry_run_install_reports_the_lines_and_writes_nothing() -> None:
    fake = FakeCrontab(b"mine\n")
    result = run(fake, "install", dry_run=True)
    assert result.payload == {
        "action": "install",
        "dry_run": True,
        "changed": True,
        "entries": [PATH_LINE, RECONCILE, PRUNE],
    }
    assert fake.writes == 0
    assert table(fake) == "mine\n"


def test_dry_run_install_of_a_current_block_changes_nothing() -> None:
    fake = FakeCrontab(BLOCK.encode())
    assert run(fake, "install", dry_run=True).payload["changed"] is False


def test_dry_run_uninstall_says_what_would_go() -> None:
    fake = FakeCrontab(f"a\n{BLOCK}".encode())
    result = run(fake, "uninstall", dry_run=True)
    assert result.payload["changed"] is True
    assert result.payload["entries"] == []
    assert fake.writes == 0


# --- reading the crontab -----------------------------------------------------------------


def test_the_calls_are_the_two_documented_argvs() -> None:
    fake = FakeCrontab()
    run(fake, "install")
    assert [s.argv for s in fake.gateway.calls] == [("crontab", "-l"), ("crontab", "-")]
    assert all(s.stdout.value == "devnull" for s in fake.gateway.calls[1:])
    assert all(s.stderr.value in ("devnull", "pipe") for s in fake.gateway.calls)


def test_a_failing_list_that_is_not_no_crontab_fails_and_writes_nothing() -> None:
    fake = FakeCrontab(list_result=FakeResult(returncode=1, stderr=b"permission SECRET-CANARY\n"))
    with pytest.raises(FailedError) as info:
        run(fake, "install")
    assert "SECRET-CANARY" not in info.value.message
    assert fake.writes == 0


def test_a_list_that_is_too_large_fails() -> None:
    fake = FakeCrontab(b"#" * (cron.MAX_TABLE + 1))
    with pytest.raises(FailedError):
        run(fake, "install")
    assert fake.writes == 0


def test_a_write_failure_fails_without_echoing_crontabs_message() -> None:
    fake = FakeCrontab(write_result=FakeResult(returncode=1, stderr=b"bad minute SECRET-CANARY"))
    with pytest.raises(FailedError) as info:
        run(fake, "install")
    assert info.value.exit_code == 12
    assert "SECRET-CANARY" not in info.value.message


def test_a_missing_crontab_program_fails_cleanly() -> None:
    class Missing:
        def start(self, spec: Any) -> Any:
            raise FileNotFoundError("SECRET-CANARY")

    with pytest.raises(FailedError) as info:
        cron.run(
            context("install"),
            cron.Env(gateway=Missing(), environ=environ()),
        )
    assert "SECRET-CANARY" not in info.value.message


def test_a_hung_crontab_is_killed_and_reported() -> None:
    fake = FakeCrontab(list_result=FakeResult(running=True))
    with pytest.raises(FailedError):
        cron.run(
            context("install"),
            cron.Env(gateway=fake.gateway, environ=environ(), timeout=0.2),
        )
    child = fake.gateway.children[0]
    assert child.signals  # the group we started got SIGKILL; nothing else was signalled


# --- malformed blocks: refused, nothing written -------------------------------------------

MALFORMED = {
    "start without end": f"a\n{START}\nPATH=/x\n",
    "end without start": f"a\n{END}\n",
    "end before start": f"{END}\n{START}\n",
    "duplicate blocks": f"{BLOCK}b\n{BLOCK}",
    "nested starts": f"{START}\n{START}\n{END}\n",
    "interleaved": f"{START}\nx\n{START}\ny\n{END}\n{END}\n",
    "second start never closed": f"{BLOCK}{START}\n",
}


@pytest.mark.parametrize("action", ["install", "uninstall"])
@pytest.mark.parametrize("name", sorted(MALFORMED))
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_malformed_block_is_refused_and_never_repaired(
    name: str, action: str, dry_run: bool
) -> None:
    fake = FakeCrontab(MALFORMED[name].encode())
    with pytest.raises(FailedError) as info:
        run(fake, action, dry_run=dry_run)
    assert info.value.exit_code == 12
    assert fake.writes == 0


@pytest.mark.parametrize(
    "line",
    [
        f"{START}  ",
        f"{START}\t",
        f"{START}\r",
        f"{START} \t \r",
    ],
)
def test_marker_lines_ignore_trailing_space_tab_and_cr(line: str) -> None:
    fake = FakeCrontab(f"{line}\nold\n{END}\r\nz\n".encode())
    run(fake, "install")
    assert table(fake) == f"{BLOCK}z\n"


@pytest.mark.parametrize(
    "line", [f" {START}", f"{START} x", f"{START}d", "# gatectl managed:", "#gatectl managed"]
)
def test_other_comment_lines_are_not_markers(line: str) -> None:
    fake = FakeCrontab(f"{line}\n".encode())
    run(fake, "install")
    assert table(fake) == f"{line}\n{BLOCK}"


# --- hostile values ----------------------------------------------------------------------

UNSAFE = [
    "/home/a\n* * * * * touch /tmp/pwn",
    "/home/a\r* * * * * x",
    "/home/a\x00b",
    "/home/a\x1b[31m",
    "/home/a\x7f",
    "/home/a\u202ex",  # bidi override
    "/home/a\u2028x",  # line separator
    "/home/a\ud800",  # lone surrogate (undecodable byte)
    "/home/a%b",
    "/home/a$(id)",
    "/home/a`id`",
    '/home/a"b',
    "/home/a'b",
    "/home/a\\b",
    "/home/a:/evil",
    "relative/home",
    "",
    " /home/a",
    "/home/a ",
    "/" + "a" * 5000,
]


@pytest.mark.parametrize("value", UNSAFE)
def test_an_unsafe_home_is_refused_and_nothing_is_written(value: str) -> None:
    fake = FakeCrontab(b"mine\n")
    with pytest.raises(UsageError) as info:
        run(fake, "install", env={"HOME": value})
    assert fake.writes == 0
    assert value.strip() == "" or value not in info.value.message
    assert "pwn" not in info.value.message


@pytest.mark.parametrize("value", [v for v in UNSAFE if v.startswith("/") and ":" not in v])
def test_an_unsafe_xdg_state_home_is_refused_and_nothing_is_written(value: str) -> None:
    fake = FakeCrontab(b"mine\n")
    with pytest.raises(UsageError) as info:
        run(fake, "install", env=environ(XDG_STATE_HOME=value))
    assert fake.writes == 0
    assert value not in info.value.message


@pytest.mark.parametrize("value", [v for v in UNSAFE if v.startswith("/")])
def test_uninstall_and_dry_run_never_need_the_values(value: str) -> None:
    fake = FakeCrontab(BLOCK.encode())
    run(fake, "uninstall", env={"HOME": value})
    assert fake.table() == b""


@pytest.mark.parametrize("value", [None, ""])
def test_a_missing_home_is_refused(value: str | None) -> None:
    fake = FakeCrontab()
    env = {} if value is None else {"HOME": value}
    with pytest.raises(UsageError):
        run(fake, "install", env=env)
    assert fake.writes == 0


SAFE_ODD = ["/home/a b", "/home/jos\u00e9", "/home/a#b", "/home/a;b&c|d", "/home/a(b)", "/home/a*b"]


@pytest.mark.parametrize("home", SAFE_ODD)
def test_an_odd_but_harmless_home_never_adds_a_line(home: str) -> None:
    fake = FakeCrontab(b"mine\n")
    run(fake, "install", env={"HOME": home})
    lines = table(fake).split("\n")
    assert lines == ["mine", *block(home=home), ""]


# --- the result ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "dry_run"), [("install", False), ("install", True), ("uninstall", False)]
)
def test_the_payload_matches_its_schema(action: str, dry_run: bool) -> None:
    fake = FakeCrontab(BLOCK.encode())
    schema_util.assert_valid("cli/cron", run(fake, action, dry_run=dry_run).payload)


def test_the_text_says_what_happened() -> None:
    fake = FakeCrontab()
    assert run(fake, "install").text == "cron install: wrote the block (3 entries)"
    assert run(fake, "install").text == "cron install: the block is already current"
    assert run(fake, "uninstall", dry_run=True).text == (
        "cron uninstall (dry run): would remove the block"
    )
    assert run(fake, "uninstall").text == "cron uninstall: removed the block"
    assert run(fake, "uninstall").text == "cron uninstall: no block to remove"


# --- the log event ------------------------------------------------------------------------


def log_events(state: Path) -> list[dict[str, Any]]:
    path = state / "log.jsonl"
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="ascii").splitlines()]


def state_dir() -> Path:
    from gatectl import audit

    return audit.state_dir()


def test_a_real_run_writes_one_cron_log_event() -> None:
    fake = FakeCrontab()
    run(fake, "install")
    run(fake, "install")
    events = log_events(state_dir())
    assert [(e["event"], e["level"], e["data"]) for e in events] == [
        ("cron", "info", {"action": "install", "changed": True}),
        ("cron", "info", {"action": "install", "changed": False}),
    ]


def test_a_dry_run_writes_no_log_event() -> None:
    run(FakeCrontab(), "install", dry_run=True)
    assert log_events(state_dir()) == []


def test_a_failure_logs_a_warning_without_the_crontab_message() -> None:
    fake = FakeCrontab(write_result=FakeResult(returncode=1, stderr=b"SECRET-CANARY"))
    with pytest.raises(FailedError):
        run(fake, "install")
    (event,) = log_events(state_dir())
    assert (event["event"], event["level"]) == ("cron", "warn")
    assert "SECRET-CANARY" not in json.dumps(event)
    assert event["data"] == {"action": "install", "changed": False, "failed": True}


def test_the_log_records_validate_against_the_schema() -> None:
    run(FakeCrontab(), "install")
    for event in log_events(state_dir()):
        schema_util.assert_valid("log", event)


def test_a_log_write_failure_never_fails_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("gatectl.audit.append_log", boom)
    fake = FakeCrontab()
    assert run(fake, "install").exit_code == 0
    assert table(fake) == BLOCK


def test_home_constant_is_what_the_helpers_use() -> None:
    assert HOME in PATH_LINE


# --- round-1 review fixes -----------------------------------------------------------------

NO_CRONTAB_FORMS = [
    b"no crontab for tester\n",
    b"crontab: no crontab for tester\n",
    b"no crontab for tester",
]


@pytest.mark.parametrize("stderr", NO_CRONTAB_FORMS)
def test_only_the_whole_no_crontab_message_means_no_crontab(stderr: bytes) -> None:
    fake = FakeCrontab(list_result=FakeResult(returncode=1, stderr=stderr))
    run(fake, "install")
    assert fake.writes == 1


@pytest.mark.parametrize(
    ("code", "stderr"),
    [
        (1, b"cannot open /var/spool: Permission denied; no crontab for u could be read\n"),
        (1, b"no crontab for u\nsomething else\n"),
        (1, b"error: no crontab for u\n"),
        (2, b"no crontab for u\n"),
        (1, b""),
    ],
)
def test_a_failed_list_that_only_mentions_no_crontab_is_a_failure(code: int, stderr: bytes) -> None:
    fake = FakeCrontab(b"mine\n", list_result=FakeResult(returncode=code, stderr=stderr))
    with pytest.raises(FailedError) as info:
        run(fake, "install")
    assert info.value.exit_code == 12
    assert fake.writes == 0
    assert fake.table() == b"mine\n"


class _BrokenStream:
    def read(self, size: int = -1) -> bytes:
        raise OSError("SECRET-CANARY")

    def close(self) -> None:
        pass


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_a_failed_drain_of_the_list_output_is_a_failure_not_an_empty_table(stream: str) -> None:
    fake = FakeCrontab(b"mine\n")
    inner = fake.gateway

    class Breaking:
        def start(self, spec: Any) -> Any:
            child = inner.start(spec)
            if spec.argv[1:] == ("-l",):
                setattr(child, stream, _BrokenStream())
            return child

    with pytest.raises(FailedError) as info:
        cron.run(context("install"), cron.Env(gateway=Breaking(), environ=environ()))
    assert info.value.exit_code == 12
    assert "SECRET-CANARY" not in info.value.message
    assert fake.writes == 0


def test_the_dry_run_text_keeps_one_entry_per_line() -> None:
    fake = FakeCrontab(b"mine\n")
    text = run(fake, "install", dry_run=True).text
    assert text.split("\n") == [
        "cron install (dry run): would write the block (3 entries)",
        PATH_LINE,
        RECONCILE,
        PRUNE,
    ]
    assert "�" not in text


def test_the_dry_run_text_sanitizes_each_line_on_its_own() -> None:
    fake = FakeCrontab(b"mine\n")
    text = run(fake, "install", dry_run=True, env={"HOME": "/home/a b"}).text
    lines = text.split("\n")
    assert len(lines) == 4
    assert lines[1] == "PATH=/home/a\ufffdb/.local/bin:/usr/local/bin:/usr/bin:/bin"


def test_a_replaced_block_that_ends_the_table_without_a_newline_still_ends_with_one() -> None:
    fake = FakeCrontab(f"a\n{START}\nPATH=/old\n{END}".encode())
    run(fake, "install")
    assert table(fake) == f"a\n{BLOCK}"


def test_a_write_timeout_says_the_old_table_may_still_be_in_place() -> None:
    fake = FakeCrontab(write_result=FakeResult(running=True))
    with pytest.raises(FailedError) as info:
        cron.run(
            context("install"),
            cron.Env(gateway=fake.gateway, environ=environ(), timeout=0.2),
        )
    assert info.value.message == (
        "crontab did not finish in time; the old table may still be in place"
    )


def test_a_read_timeout_says_nothing_was_changed() -> None:
    fake = FakeCrontab(list_result=FakeResult(running=True))
    with pytest.raises(FailedError) as info:
        cron.run(
            context("install"),
            cron.Env(gateway=fake.gateway, environ=environ(), timeout=0.2),
        )
    assert info.value.message == "crontab did not finish in time; nothing was changed"


@pytest.mark.parametrize("value", [v for v in UNSAFE if v.startswith("/") and ":" not in v][:3])
def test_a_dry_run_uninstall_never_needs_the_values(value: str) -> None:
    fake = FakeCrontab(BLOCK.encode())
    result = run(fake, "uninstall", dry_run=True, env={"HOME": value})
    assert result.payload["changed"] is True
    assert fake.writes == 0


@pytest.mark.parametrize("value", ["/home/a\n* * * * * pwn", "relative", ""])
def test_a_dry_run_install_with_an_unsafe_home_is_refused_before_any_crontab_call(
    value: str,
) -> None:
    fake = FakeCrontab(b"mine\n")
    with pytest.raises(UsageError) as info:
        run(fake, "install", dry_run=True, env={"HOME": value})
    assert info.value.exit_code == 2
    assert fake.gateway.calls == []
