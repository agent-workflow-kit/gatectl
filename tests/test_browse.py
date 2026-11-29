"""``gatectl browse``: same data as decisions/show/stats, read-only, TTY-only, hostile text."""

from __future__ import annotations

import argparse
import curses
import os
import signal
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from gatectl import browse, browseview, signals
from gatectl.cli import main
from tests.command_util import config_file, isolate, rule
from tests.history_util import REPO, did, put_decision, put_outcome, ts

HOSTILE = "evil\x1b[31m\x1b]0;x\x07‮\x00end"


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


@pytest.fixture
def config(tmp_path: Path) -> str:
    return config_file(
        tmp_path, {"policies": {"p": {"checks": [rule()]}, "q": {"checks": [rule()]}}}
    )


def ns(**kw: Any) -> argparse.Namespace:
    base: dict[str, Any] = dict.fromkeys(
        ("since", "policy", "repo", "object_id", "outcome", "decision", "declared", "limit")
    )
    base.update(kw)
    return argparse.Namespace(**base)


def seed(state_dir: Path) -> None:
    put_decision(state_dir, did(1), when=ts(1), policy="p", scope=REPO, repo=REPO)
    put_decision(state_dir, did(2), when=ts(2), policy="q", decision="deny", reason="check_denied")
    put_decision(state_dir, did(3), when=ts(3), policy="p", declared={"head": "abc"})
    put_outcome(state_dir, did(1), "disagree")


def out_of(capsys: pytest.CaptureFixture[str], *argv: str) -> str:
    assert main([*argv]) == 0
    return capsys.readouterr().out.rstrip("\n")


FILTERS: list[tuple[list[str], dict[str, Any]]] = [
    ([], {}),
    (["--policy", "p"], {"policy": "p"}),
    (["--decision", "deny"], {"decision": "deny"}),
    (["--outcome", "disagree"], {"outcome": "disagree"}),
    (["--outcome", "pending", "--policy", "p"], {"outcome": "pending", "policy": "p"}),
    (["--repo", REPO], {"repo": REPO}),
    (["--repo", "*"], {"repo": "*"}),
    (["--limit", "2"], {"limit": "2"}),
    (["--declared", "head=abc"], {"declared": "head=abc"}),
    (["--object-id", "42"], {"object_id": "42"}),
]


@pytest.mark.parametrize(("flags", "kw"), FILTERS)
def test_the_list_is_the_text_of_decisions_for_the_same_filters(
    capsys: pytest.CaptureFixture[str],
    config: str,
    state_dir: Path,
    flags: list[str],
    kw: dict[str, Any],
) -> None:
    seed(state_dir)
    expected = out_of(capsys, "decisions", "--config", config, *flags).split("\n")
    source = browse.Source.open(ns(**kw), config)
    rows, truncated = source.rows()
    shown = [r.line for r in rows]
    if truncated:
        expected = expected[:-1]  # the "(truncated ...)" note is in the title of the screen
    if expected == ["no decisions"]:
        expected = []
    assert shown == expected


def test_a_truncated_list_is_flagged(config: str, state_dir: Path) -> None:
    seed(state_dir)
    _, truncated = browse.Source.open(ns(limit="2"), config).rows()
    assert truncated is True


def test_detail_is_the_text_of_show(
    capsys: pytest.CaptureFixture[str], config: str, state_dir: Path
) -> None:
    seed(state_dir)
    put_outcome(state_dir, did(3), "agree", actor="human:ann")
    source = browse.Source.open(ns(), config)
    for n in (1, 2, 3):
        expected = out_of(capsys, "show", did(n), "--config", config).split("\n")
        assert source.detail(did(n)) == expected


def test_stats_is_the_text_of_stats_for_the_same_filters(
    capsys: pytest.CaptureFixture[str], config: str, state_dir: Path
) -> None:
    seed(state_dir)
    for flags, kw in (
        ([], {}),
        (["--policy", "p"], {"policy": "p"}),
        (["--repo", REPO], {"repo": REPO}),
    ):
        expected = out_of(capsys, "stats", "--config", config, *flags).split("\n")
        assert browse.Source.open(ns(**kw), config).stats() == expected


def test_a_missing_store_is_an_empty_list_and_creates_nothing(config: str, state_dir: Path) -> None:
    source = browse.Source.open(ns(), config)
    assert source.rows() == ([], False)
    assert source.stats() == ["no records"]
    assert not state_dir.exists()


def test_bad_filters_are_usage_errors_before_the_terminal_is_touched(config: str) -> None:
    from gatectl.errors import UsageError

    for bad in (ns(limit="0"), ns(limit="SECRET"), ns(policy="Bad Name"), ns(declared="x")):
        with pytest.raises(UsageError) as exc:
            browse.Source.open(bad, config)
        assert "SECRET" not in str(exc.value.message)
    with pytest.raises(UsageError):
        browse.Source.open(ns(policy="nope"), config).rows()


# --- the refusal when there is no terminal ----------------------------------------------------


@pytest.mark.parametrize("extra", [[], ["--policy", "SECRET-x"], ["--limit", "bad"]])
def test_without_a_tty_browse_exits_2_with_fixed_text(
    capsys: pytest.CaptureFixture[str], config: str, extra: list[str]
) -> None:
    code = main(["browse", "--config", config, *extra])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err == f"gatectl: usage: {browse.NEED_TTY}\n"
    assert "SECRET" not in captured.err


@pytest.mark.parametrize(
    "extra", [["--repo", "SECRET x"], ["--outcome", "SECRET"], ["--decision", "SECRET"]]
)
def test_a_global_flag_error_comes_before_the_terminal_check_and_echoes_nothing(
    capsys: pytest.CaptureFixture[str], config: str, extra: list[str]
) -> None:
    code = main(["browse", "--config", config, *extra])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err.startswith("gatectl: usage: ")
    assert browse.NEED_TTY not in captured.err
    assert "SECRET" not in captured.err


def test_stdout_alone_being_a_tty_is_not_enough(
    capsys: pytest.CaptureFixture[str], config: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(browse, "_stdout_is_tty", lambda: True)
    assert main(["browse", "--config", config]) == 2
    assert browse.NEED_TTY in capsys.readouterr().err


def test_stdin_alone_being_a_tty_is_not_enough(
    capsys: pytest.CaptureFixture[str], config: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("gatectl.cli._stdin_is_tty", lambda: True)
    assert main(["browse", "--config", config]) == 2
    assert browse.NEED_TTY in capsys.readouterr().err


def test_browse_has_no_json_form(capsys: pytest.CaptureFixture[str], config: str) -> None:
    assert main(["browse", "--config", config, "--json"]) == 2
    assert capsys.readouterr().out.count("\n") == 1  # the error envelope only


# --- handle(): the initial load and the terminal errors, with curses stubbed -------------------


@pytest.fixture
def tty(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Both streams look like a TTY; ``curses.wrapper`` is a stub that records the call."""
    calls: list[Any] = []
    monkeypatch.setattr("gatectl.cli._stdin_is_tty", lambda: True)
    monkeypatch.setattr(browse, "_stdout_is_tty", lambda: True)
    monkeypatch.setattr(curses, "wrapper", lambda fn: calls.append(fn))
    return calls


def test_a_bad_config_exits_2_before_curses(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, tty: list[Any]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("policies: [unclosed\n")
    assert main(["browse", "--config", str(bad)]) == 2
    assert tty == []
    assert capsys.readouterr().out == ""


def test_a_missing_state_db_with_history_exits_1_before_curses(
    capsys: pytest.CaptureFixture[str], config: str, state_dir: Path, tty: list[Any]
) -> None:
    state_dir.mkdir(parents=True, mode=0o700)
    (state_dir / "audit.jsonl").write_text('{"ts":"2026-11-24T12:00:00.000000Z"}\n')
    assert main(["browse", "--config", config]) == 1
    assert tty == []
    assert capsys.readouterr().err.startswith("gatectl: internal: state.db is missing")


def test_a_tampered_row_exits_1_before_curses(
    capsys: pytest.CaptureFixture[str], config: str, state_dir: Path, tty: list[Any]
) -> None:
    put_decision(state_dir, did(1), policy="p", raw={"declared_json": "{}\x00x"})
    assert main(["browse", "--config", config]) == 1
    assert tty == []
    assert "\x00" not in capsys.readouterr().err


def test_a_good_start_reaches_curses_wrapper(config: str, state_dir: Path, tty: list[Any]) -> None:
    seed(state_dir)
    assert main(["browse", "--config", config]) == 0
    assert len(tty) == 1


def test_a_terminal_error_without_a_signal_is_internal_exit_1(
    capsys: pytest.CaptureFixture[str], config: str, tty: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fn: Any) -> None:
        raise curses.error("setupterm: could not find terminal")

    monkeypatch.setattr(curses, "wrapper", fail)
    assert main(["browse", "--config", config]) == 1
    assert capsys.readouterr().err == "gatectl: internal: cannot use the terminal\n"


def test_a_terminal_error_on_a_closed_terminal_is_a_clean_exit(
    config: str, tty: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fn: Any) -> None:
        raise curses.error("endwin() returned ERR")

    monkeypatch.setattr(curses, "wrapper", fail)
    monkeypatch.setattr(browse, "_stdin_is_dead", lambda: True)
    assert main(["browse", "--config", config]) == 0


def test_a_terminal_error_during_a_signal_exits_128_plus_the_signal(
    config: str, tty: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fn: Any) -> None:
        signal.raise_signal(signal.SIGTERM)  # the trap is installed: this only sets its flag
        raise curses.error("endwin() returned ERR")

    monkeypatch.setattr(curses, "wrapper", fail)
    assert main(["browse", "--config", config]) == 128 + signal.SIGTERM


# --- the loop, against a fake screen ----------------------------------------------------------


class Screen:
    def __init__(self, keys: list[int], size: tuple[int, int] = (24, 80)) -> None:
        self.keys = list(keys)
        self.size = size
        self.sizes: list[tuple[int, int]] = []
        self.written: list[tuple[int, int, str]] = []
        self.fail_write = False
        self.on_getch: Any = None

    def timeout(self, ms: int) -> None:
        pass

    def getmaxyx(self) -> tuple[int, int]:
        if self.sizes:
            self.size = self.sizes.pop(0)
        return self.size

    def erase(self) -> None:
        self.written.append((-1, -1, "<erase>"))

    def addstr(self, y: int, x: int, text: str, attr: int = 0) -> None:
        if self.fail_write:
            raise curses.error("addstr() returned ERR")
        self.written.append((y, x, text))

    def refresh(self) -> None:
        pass

    def getch(self) -> int:
        if self.on_getch is not None:
            self.on_getch()
        return self.keys.pop(0) if self.keys else ord("q")


def run(screen: Screen, config: str, **kw: Any) -> None:
    source = browse.Source.open(ns(**kw), config)
    rows, truncated = source.rows()
    view = browseview.View(
        rows=[browseview.Row(r.decision_id, r.line) for r in rows],
        truncated=truncated,
        header=source.header,
    )
    trap = signals.Trap()
    browse.run_loop(screen, view, source, trap)


def keys(text: str) -> list[int]:
    return [ord(c) for c in text]


def test_q_quits_and_enter_then_back_navigates(config: str, state_dir: Path) -> None:
    seed(state_dir)
    screen = Screen(keys("j") + [10] + keys("hsh") + keys("q"))
    run(screen, config)
    text = "\n".join(t for _, _, t in screen.written)
    assert did(3) in text and "track records" in text


def test_the_screen_never_gets_raw_hostile_text(config: str, state_dir: Path) -> None:
    put_decision(
        state_dir,
        did(1),
        policy="p",
        reason="all_passed",
        object_id=HOSTILE,
        declared={"k" + HOSTILE: HOSTILE},
        checks=[
            {
                "name": "c",
                "type": "rule",
                "verdict": "allow",
                "reason": None,
                "detail": HOSTILE * 50,
                "duration_ms": 1,
            }
        ],
    )
    screen = Screen([10, ord("s"), ord("?")])
    run(screen, config)
    assert len(screen.written) > 5
    for _, _, text in screen.written:
        assert all(ch == " " or ch.isprintable() for ch in text), repr(text)


def test_resize_redraws_at_the_new_size_and_tiny_sizes_do_not_fail(
    config: str, state_dir: Path
) -> None:
    seed(state_dir)
    screen = Screen([curses.KEY_RESIZE, curses.KEY_RESIZE, curses.KEY_RESIZE, ord("j"), ord("q")])
    screen.sizes = [(24, 80), (1, 1), (0, 0), (5, 3), (30, 100)]
    run(screen, config)
    assert screen.written


def test_a_write_error_from_curses_is_not_fatal(config: str, state_dir: Path) -> None:
    seed(state_dir)
    screen = Screen(keys("jq"))
    screen.fail_write = True
    run(screen, config)


def test_a_failed_reload_shows_a_status_line_and_keeps_the_screen(
    config: str, state_dir: Path
) -> None:
    seed(state_dir)
    source = browse.Source.open(ns(), config)
    rows, _ = source.rows()
    view = browseview.View(
        rows=[browseview.Row(r.decision_id, r.line) for r in rows], truncated=False, header="h"
    )

    def boom() -> Any:
        raise RuntimeError("SECRET /home/x")

    source.rows = boom  # type: ignore[method-assign]
    assert browse.dispatch(view, source, "reload", 24) is True
    assert "SECRET" not in view.status and view.status
    assert len(view.rows) == 3


def test_detail_of_a_pruned_decision_is_a_status_not_a_crash(config: str, state_dir: Path) -> None:
    seed(state_dir)
    source = browse.Source.open(ns(), config)
    rows, _ = source.rows()
    view = browseview.View(
        rows=[browseview.Row("gd-aaaaaaaaaaaa", "gone")]
        + [browseview.Row(r.decision_id, r.line) for r in rows],
        truncated=False,
        header="h",
    )
    assert browse.dispatch(view, source, "enter", 24) is True
    assert view.mode == "list" and "no such decision" in view.status


def test_a_signal_ends_the_loop_with_terminated(config: str, state_dir: Path) -> None:
    seed(state_dir)
    source = browse.Source.open(ns(), config)
    view = browseview.View(rows=[], truncated=False, header="h")
    screen = Screen([])
    with signals.Trap() as trap:
        screen.on_getch = lambda: os.kill(os.getpid(), signal.SIGTERM)
        screen.keys = [-1, -1]
        with pytest.raises(signals.Terminated) as exc:
            browse.run_loop(screen, view, source, trap)
    assert exc.value.exit_code == 128 + signal.SIGTERM


KEY_TABLE: list[tuple[Any, str]] = [
    (curses.KEY_DOWN, "down"),
    (curses.KEY_UP, "up"),
    (curses.KEY_NPAGE, "pgdn"),
    (curses.KEY_PPAGE, "pgup"),
    (curses.KEY_HOME, "home"),
    (curses.KEY_END, "end"),
    (curses.KEY_ENTER, "enter"),
    (curses.KEY_RIGHT, "enter"),
    (curses.KEY_LEFT, "back"),
    (curses.KEY_BACKSPACE, "back"),
    ("j", "down"),
    ("k", "up"),
    (" ", "pgdn"),
    ("\x06", "pgdn"),
    ("\x02", "pgup"),
    ("g", "home"),
    ("G", "end"),
    ("\n", "enter"),
    ("\r", "enter"),
    ("l", "enter"),
    ("h", "back"),
    ("\x7f", "back"),
    ("\x08", "back"),
    ("\x1b", "back"),
    ("s", "stats"),
    ("r", "reload"),
    ("?", "help"),
    ("q", "quit"),
]


@pytest.mark.parametrize(("key", "expected"), KEY_TABLE)
def test_key_mapping_covers_each_documented_key(key: Any, expected: str) -> None:
    assert browse.key_of(key if isinstance(key, int) else ord(key)) == expected


@pytest.mark.parametrize("key", ["z", "x", "Q", "\t", "J"])
def test_an_undocumented_key_maps_to_nothing(key: str) -> None:
    assert browse.key_of(ord(key)) is None
    assert browse.key_of(-1) is None


# --- reload and help keep the open screen -------------------------------------------------------


def test_reload_on_the_detail_screen_re_reads_the_detail_and_keeps_the_scroll(
    config: str, state_dir: Path
) -> None:
    seed(state_dir)
    source = browse.Source.open(ns(), config)
    rows, _ = source.rows()
    view = browseview.View(rows=rows, truncated=False, header="h")
    assert browse.dispatch(view, source, "enter", 24) is True
    shown = view.detail_id
    assert view.mode == "detail" and shown is not None
    assert not any("agree" in line for line in view.body)
    put_outcome(state_dir, shown, "agree", actor="human:ann")
    assert browse.dispatch(view, source, "reload", 24) is True
    assert view.mode == "detail"
    assert view.body == source.detail(shown)
    assert any("agree" in line for line in view.body)


def test_reload_on_the_stats_screen_re_reads_the_records(config: str, state_dir: Path) -> None:
    seed(state_dir)
    source = browse.Source.open(ns(), config)
    rows, _ = source.rows()
    view = browseview.View(rows=rows, truncated=False, header="h")
    assert browse.dispatch(view, source, "stats", 24) is True
    before = list(view.body)
    put_decision(state_dir, did(9), when=ts(9), policy="p", scope=REPO, repo=REPO)
    assert browse.dispatch(view, source, "reload", 24) is True
    assert view.mode == "stats"
    assert view.body == source.stats() and view.body != before


# --- a terminal that is gone ------------------------------------------------------------------


def test_a_dead_stdin_ends_the_loop_like_q(
    config: str, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(state_dir)
    monkeypatch.setattr(browse, "_stdin_is_dead", lambda: True)
    screen = Screen([-1])
    run(screen, config)
    assert screen.keys == []  # it stopped at the first empty read, not at the fallback q


def test_an_idle_poll_with_a_live_stdin_keeps_looping(
    config: str, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(state_dir)
    monkeypatch.setattr(browse, "_stdin_is_dead", lambda: False)
    screen = Screen([-1, -1, ord("q")])
    run(screen, config)
    assert screen.keys == []


def test_stdin_is_dead_sees_a_hung_up_pipe_and_not_a_live_one() -> None:
    r, w = os.pipe()
    saved = os.dup(0)
    try:
        os.dup2(r, 0)
        assert browse._stdin_is_dead() is False  # noqa: SLF001
        os.close(w)
        w = -1
        assert browse._stdin_is_dead() is True  # noqa: SLF001
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(r)
        if w != -1:
            os.close(w)


# --- read-only --------------------------------------------------------------------------------


def snapshot(directory: Path) -> dict[str, tuple[int, int, bytes]]:
    out = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            st = path.stat()
            out[str(path.relative_to(directory))] = (st.st_mtime_ns, st.st_size, path.read_bytes())
    return out


def test_browsing_writes_nothing(config: str, state_dir: Path) -> None:
    seed(state_dir)
    (state_dir / "audit.jsonl").write_bytes(b'{"x":1}\n')
    (state_dir / "log.jsonl").write_bytes(b'{"y":2}\n')
    before = snapshot(state_dir)
    names = {p.name for p in state_dir.iterdir()}
    run(Screen([10, ord("s"), ord("r"), ord("?"), ord("h"), ord("q")]), config)
    after = snapshot(state_dir)
    for name in ("state.db", "audit.jsonl", "log.jsonl"):
        assert before[name] == after[name]
    assert {p.name for p in state_dir.iterdir()} <= names | {"state.db-wal", "state.db-shm"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
@pytest.mark.skipif(
    sqlite3.sqlite_version_info < (3, 22), reason="a read-only WAL database needs SQLite 3.22"
)
def test_browsing_works_from_a_read_only_state_directory(config: str, state_dir: Path) -> None:
    seed(state_dir)
    before = snapshot(state_dir)
    os.chmod(state_dir, 0o500)
    try:
        run(Screen([10, ord("s"), ord("q")]), config)
    finally:
        os.chmod(state_dir, 0o700)
    assert snapshot(state_dir)["state.db"] == before["state.db"]
