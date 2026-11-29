"""The optional cap on agent runs per hour, ``agent.max_runs_per_hour`` (interface.md, Agent
checks: Rate limit; Reasons: ``busy``). Issue #40.

The count and the claim are one ``BEGIN IMMEDIATE`` transaction inside ``slots.try_acquire``, so
the cap holds across processes. A cached result never reaches it (the cache lookup comes first).
"""

from __future__ import annotations

import multiprocessing
import sqlite3
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from gatectl import slots, store
from tests.agent_util import Fake, config, judged, limits_env
from tests.check_util import REPO, do_check, isolate, rows, write_input
from tests.command_util import config_file
from tests.proc_util import Tracker

NOW = datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)
LATER = NOW + timedelta(seconds=90)


def decision(n: int) -> str:
    return "gd-" + "a" * 10 + "abcdefghij"[n // 10 % 10] + "abcdefghij"[n % 10]


@pytest.fixture
def sdir(tmp_path: Path) -> Path:
    return tmp_path / "state" / "gatectl"


@pytest.fixture
def st(sdir: Path) -> Iterator[store.Store]:
    s = store.open_store(sdir, create=True)
    assert s is not None
    yield s
    s.close()


def claim(
    s: store.Store, n: int, limit: int | None, *, now: datetime = NOW, cap: int = 32
) -> slots.Slot | None:
    got = slots.try_acquire(
        s,
        decision_id=decision(n),
        max_parallel=cap,
        expires_at=now + timedelta(seconds=90),
        now=now,
        max_runs_per_hour=limit,
    )
    if got is not None:
        slots.release(s, got)  # the slot is free again; the run stays counted
    return got


def runs(s: store.Store) -> int:
    return int(s.con.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0])


# --- the slot layer ---------------------------------------------------------------------------


def test_without_a_limit_nothing_is_counted_or_refused(st: store.Store) -> None:
    for n in range(8):
        assert claim(st, n, None) is not None
    assert runs(st) == 0


def test_the_run_over_the_limit_is_refused_even_with_free_slots(st: store.Store) -> None:
    assert claim(st, 1, 2) is not None
    assert claim(st, 2, 2) is not None
    with pytest.raises(slots.RateLimited):
        claim(st, 3, 2)
    assert runs(st) == 2  # the refused attempt claimed nothing
    assert st.con.execute("SELECT COUNT(*) FROM agent_slots").fetchone() == (0,)


def test_a_refused_attempt_takes_no_slot_and_a_slot_refusal_claims_no_run(
    st: store.Store,
) -> None:
    held = slots.try_acquire(
        st, decision_id=decision(1), max_parallel=1, expires_at=LATER, now=NOW, max_runs_per_hour=5
    )
    assert held is not None and runs(st) == 1
    got = slots.try_acquire(
        st, decision_id=decision(2), max_parallel=1, expires_at=LATER, now=NOW, max_runs_per_hour=5
    )
    assert got is None  # every slot live: busy as before
    assert runs(st) == 1  # a run that did not start is not counted


def test_a_run_leaves_the_window_after_exactly_one_hour(st: store.Store) -> None:
    assert claim(st, 1, 1) is not None
    just_inside = NOW + timedelta(hours=1) - timedelta(microseconds=1)
    with pytest.raises(slots.RateLimited):
        claim(st, 2, 1, now=just_inside)
    assert claim(st, 3, 1, now=NOW + timedelta(hours=1)) is not None


def test_runs_older_than_the_window_are_forgotten_not_kept_forever(st: store.Store) -> None:
    for n in range(4):
        assert claim(st, n, 10) is not None
    assert runs(st) == 4
    assert claim(st, 9, 10, now=NOW + timedelta(hours=3)) is not None
    assert runs(st) == 1


def test_a_clock_that_went_backwards_does_not_free_the_cap(st: store.Store) -> None:
    assert claim(st, 1, 1) is not None
    with pytest.raises(slots.RateLimited):
        claim(st, 2, 1, now=NOW - timedelta(minutes=30))


@pytest.mark.parametrize("bad", [0, -1, 1_000_001, 2.5, "3", True, False, float("nan")])
def test_a_hostile_limit_is_a_value_error_not_a_silent_off(st: store.Store, bad: Any) -> None:
    with pytest.raises(ValueError):
        claim(st, 1, bad)
    assert runs(st) == 0


def test_a_huge_but_valid_limit_never_refuses(st: store.Store) -> None:
    for n in range(5):
        assert claim(st, n, 1_000_000) is not None


def test_wait_for_slot_does_not_wait_out_a_rate_limit(st: store.Store) -> None:
    claim(st, 1, 1)
    sleeps: list[float] = []
    with pytest.raises(slots.RateLimited):
        slots.wait_for_slot(
            st,
            decision_id=decision(2),
            max_parallel=3,
            expires_at=LATER,
            launch_window=lambda: 1000.0,
            min_start_budget=1.0,
            sleep=sleeps.append,
            now=lambda: NOW,
            max_runs_per_hour=1,
        )
    assert sleeps == []


def test_an_old_database_without_the_table_is_migrated_and_keeps_its_rows(sdir: Path) -> None:
    sdir.mkdir(parents=True, mode=0o700)
    first = store.MIGRATIONS[0]
    con = sqlite3.connect(sdir / "state.db")
    con.execute("PRAGMA journal_mode=WAL")
    for sql in first[1]:
        con.execute(sql)
    con.execute("INSERT OR REPLACE INTO meta VALUES('schema_version', '1')")
    con.execute("INSERT INTO agent_slots VALUES(1, '1', 'b', 'gd-aaaaaaaaaaaa', NULL, 't', 'e')")
    con.commit()
    con.close()
    (sdir / "state.db").chmod(0o600)
    s = store.open_store(sdir, create=True)
    assert s is not None
    try:
        assert s.schema_version() == store.latest_version() >= 2
        assert s.con.execute("SELECT COUNT(*) FROM agent_slots").fetchone() == (1,)
        assert runs(s) == 0
    finally:
        s.close()


# --- across processes -------------------------------------------------------------------------


def _racer(directory: str, index: int, limit: int, start_at: float, out: Any) -> None:
    s = store.open_store(Path(directory), create=True, busy_timeout=30.0)
    assert s is not None
    while time.time() < start_at:  # a shared start line: the claims overlap
        time.sleep(0.001)
    verdict = "started"
    deadline = time.monotonic() + 60
    while True:
        try:
            got = slots.try_acquire(
                s,
                decision_id=decision(index),
                max_parallel=32,
                expires_at=datetime.now(UTC) + timedelta(seconds=90),
                max_runs_per_hour=limit,
            )
        except slots.RateLimited:
            verdict = "limited"
            break
        except store.StoreBusyError:
            if time.monotonic() > deadline:
                verdict = "busy_timeout"
                break
            time.sleep(0.01)  # load: retry as wait_for_slot does
            continue
        if got is not None:
            slots.release(s, got)
            break
        if time.monotonic() > deadline:
            verdict = "timeout"
            break
        time.sleep(0.01)
    out.put((index, verdict))
    s.close()


def test_processes_racing_for_the_last_run_start_exactly_the_cap(sdir: Path) -> None:
    s = store.open_store(sdir, create=True)
    assert s is not None
    s.close()
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()
    racers, limit = 8, 3
    start_at = time.time() + 6.0  # spawn is slow on a loaded machine
    procs = [
        ctx.Process(target=_racer, args=(str(sdir), i, limit, start_at, out)) for i in range(racers)
    ]
    try:
        for p in procs:
            p.start()
        results = [out.get(timeout=120) for _ in procs]
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()  # exactly the Process objects this test started
            p.join(10)
    verdicts = sorted(v for _, v in results)
    assert "busy_timeout" not in verdicts, f"store stayed busy for a racer: {results}"
    assert verdicts == ["limited"] * (racers - limit) + ["started"] * limit
    check = store.open_store(sdir, create=False)
    assert check is not None
    try:
        assert runs(check) == limit
    finally:
        check.close()


# --- inside ``check`` ---------------------------------------------------------------------------


def two_inputs(tmp_path: Path) -> tuple[str, str]:
    return (
        write_input(tmp_path, {"ci": "one", "repo": REPO}, "a.json"),
        write_input(tmp_path, {"ci": "two", "repo": REPO}, "b.json"),
    )


def test_over_the_cap_an_agent_check_does_not_start_and_escalates_busy(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    fake = Fake(tmp_path)
    limits_env(monkeypatch, tracker)
    judged(monkeypatch)
    path = config_file(tmp_path, config(fake, agent_block={"max_runs_per_hour": 1}))
    one, two = two_inputs(tmp_path)
    _, first, _ = do_check(capsys, path, "p", "--input", one)
    assert first["checks"][0]["verdict"] == "allow"
    calls = len(fake.argvs())
    _, second, _ = do_check(capsys, path, "p", "--input", two)
    entry = second["checks"][0]
    assert (entry["verdict"], entry["reason"]) == ("escalate", "busy")
    assert "rate limit" in entry["detail"]
    assert len(fake.argvs()) == calls  # no session started
    assert rows(sdir, "SELECT * FROM agent_slots") == []
    assert rows(sdir, "SELECT COUNT(*) FROM agent_runs") == [(1,)]


def test_a_cached_result_does_not_count_against_the_cap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    fake = Fake(tmp_path)
    limits_env(monkeypatch, tracker)
    judged(monkeypatch)
    path = config_file(tmp_path, config(fake, agent_block={"max_runs_per_hour": 1}))
    one, _ = two_inputs(tmp_path)
    do_check(capsys, path, "p", "--input", one)
    for _ in range(3):  # the cap is spent, the cached answer is still served
        _, doc, _ = do_check(capsys, path, "p", "--input", one)
        assert doc["checks"][0]["reused"] is True and doc["checks"][0]["verdict"] == "allow"
    assert rows(sdir, "SELECT COUNT(*) FROM agent_runs") == [(1,)]


def test_with_the_key_unset_behavior_is_unchanged(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    sdir = isolate(monkeypatch, tmp_path)
    fake = Fake(tmp_path)
    limits_env(monkeypatch, tracker)
    judged(monkeypatch)
    path = config_file(tmp_path, config(fake))
    one, two = two_inputs(tmp_path)
    for p in (one, two):
        _, doc, _ = do_check(capsys, path, "p", "--input", p)
        assert doc["checks"][0]["verdict"] == "allow"
    assert rows(sdir, "SELECT COUNT(*) FROM agent_runs") == [(0,)]
