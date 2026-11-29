"""The maintenance lease of ``reconcile`` and ``prune`` (interface.md, Maintenance lease)."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from gatectl import maintenance, procinfo, store
from tests.proc_util import Tracker


@pytest.fixture
def sdir(tmp_path: Path) -> Path:
    return tmp_path / "state" / "gatectl"


@pytest.fixture
def st(sdir: Path) -> Iterator[store.Store]:
    s = store.open_store(sdir, create=True)
    assert s is not None
    yield s
    s.close()


def put(s: store.Store, key: str, value: Any) -> None:
    with s.write():
        s.con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))


def raw(s: store.Store, key: str) -> Any:
    found = s.con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchall()
    return found[0][0] if found else None


def holder_json(pid: int, start: str | None, boot: str | None) -> str:
    return json.dumps({"pid": pid, "start": start, "boot_id": boot})


def test_the_first_caller_gets_the_lease_and_the_row_names_it(st: store.Store) -> None:
    lease = maintenance.acquire(st, "reconcile")
    assert lease is not None
    stored = json.loads(raw(st, "lease:reconcile"))
    assert stored == {
        "pid": os.getpid(),
        "start": procinfo.start_time(os.getpid()),
        "boot_id": procinfo.boot_id(),
    }
    assert (lease.pid, lease.command) == (os.getpid(), "reconcile")


def test_a_live_holder_means_already_running(st: store.Store) -> None:
    assert maintenance.acquire(st, "reconcile") is not None
    assert maintenance.acquire(st, "reconcile") is None


def test_a_live_holder_in_another_process_is_respected(
    st: store.Store, tracker: Tracker, tmp_path: Path
) -> None:
    child = subprocess.Popen(["/bin/sleep", "60"])  # noqa: S603 - a fixed test program
    tracker.track_child(child.pid)
    tracker.expect_survivor(child.pid)  # alive on purpose; killed by its handle on teardown
    start = procinfo.start_time(child.pid)
    put(st, "lease:reconcile", holder_json(child.pid, start, procinfo.boot_id()))
    assert maintenance.acquire(st, "reconcile") is None
    assert maintenance.holder_of(st, "reconcile") is not None


def test_the_two_commands_have_independent_leases(st: store.Store) -> None:
    assert maintenance.acquire(st, "reconcile") is not None
    assert maintenance.acquire(st, "prune") is not None
    assert maintenance.acquire(st, "prune") is None


def test_a_dead_holder_is_taken_over(st: store.Store) -> None:
    # This very pid with another start time is a reused pid: dead.
    put(st, "lease:reconcile", holder_json(os.getpid(), "1", procinfo.boot_id()))
    lease = maintenance.acquire(st, "reconcile")
    assert lease is not None
    assert json.loads(raw(st, "lease:reconcile"))["start"] == procinfo.start_time(os.getpid())


def test_a_holder_from_another_boot_is_dead(st: store.Store) -> None:
    put(
        st,
        "lease:reconcile",
        holder_json(os.getpid(), procinfo.start_time(os.getpid()), "not-this-boot"),
    )
    assert maintenance.acquire(st, "reconcile") is not None


def test_an_exited_holder_is_dead(st: store.Store, tmp_path: Path) -> None:
    child = subprocess.Popen(["/bin/true"])  # noqa: S603
    start = procinfo.start_time(child.pid)
    child.wait(timeout=10)
    put(st, "lease:prune", holder_json(child.pid, start, procinfo.boot_id()))
    assert maintenance.acquire(st, "prune") is not None


@pytest.mark.parametrize(
    "value",
    [
        "not json",
        "",
        "[]",
        "null",
        "7",
        '{"pid": true, "start": "1", "boot_id": "b"}',
        '{"pid": "5", "start": "1", "boot_id": "b"}',
        '{"pid": 0, "start": "1", "boot_id": "b"}',
        '{"pid": -4, "start": "1", "boot_id": "b"}',
        '{"pid": 99999999999, "start": "1", "boot_id": "b"}',
        '{"pid": 1, "start": 5, "boot_id": "b"}',
        '{"pid": 1, "start": null, "boot_id": null}',
        '{"pid": 1}',
        '{"pid": 1, "start": "../x", "boot_id": "b"}',
        "x" * 100_000,
        '{"pid": 1, "start": "1", "boot_id": "' + "b" * 100_000 + '"}',
        "\x00\x01‮",
        '{"pid": 1, "start": "1", "boot_id": "b", "pid": 2}',
        12345,
        b"\xff\xfe",
        None,
    ],
)
def test_an_unreadable_holder_is_taken_over_never_trusted(st: store.Store, value: Any) -> None:
    put(st, "lease:reconcile", value)
    assert maintenance.acquire(st, "reconcile") is not None
    assert maintenance.holder_of(st, "reconcile") is not None


def test_release_deletes_only_the_own_row(st: store.Store) -> None:
    lease = maintenance.acquire(st, "reconcile")
    assert lease is not None
    assert maintenance.release(st, lease) is True
    assert raw(st, "lease:reconcile") is None
    assert maintenance.release(st, lease) is False  # already gone: not an error


def test_release_leaves_a_successors_row(st: store.Store) -> None:
    lease = maintenance.acquire(st, "reconcile")
    assert lease is not None
    successor = holder_json(1, "42", "other")
    put(st, "lease:reconcile", successor)
    assert maintenance.release(st, lease) is False
    assert raw(st, "lease:reconcile") == successor


def test_hold_releases_on_every_way_out(st: store.Store) -> None:
    with maintenance.hold(st, "reconcile") as lease:
        assert lease is not None
        assert raw(st, "lease:reconcile") is not None
    assert raw(st, "lease:reconcile") is None
    with pytest.raises(RuntimeError), maintenance.hold(st, "reconcile") as lease:
        raise RuntimeError("boom")
    assert raw(st, "lease:reconcile") is None


def test_hold_yields_none_and_deletes_nothing_when_another_holds_it(st: store.Store) -> None:
    assert maintenance.acquire(st, "reconcile") is not None
    with maintenance.hold(st, "reconcile") as lease:
        assert lease is None
    assert raw(st, "lease:reconcile") is not None  # the first holder's row stays


@pytest.mark.parametrize("name", ["", "check", "reconcile ", "lease:reconcile", "../x", "Prune"])
def test_only_the_two_commands_have_leases(st: store.Store, name: str) -> None:
    with pytest.raises(ValueError):
        maintenance.acquire(st, name)


def test_exactly_one_of_many_concurrent_callers_gets_the_lease(sdir: Path) -> None:
    store.open_store(sdir, create=True).close()  # type: ignore[union-attr]
    winners: list[object] = []
    lock = threading.Lock()
    barrier = threading.Barrier(8)

    def worker() -> None:
        s = store.open_store(sdir, create=True)
        assert s is not None
        try:
            barrier.wait(timeout=10)
            got = maintenance.acquire(s, "reconcile")
        finally:
            s.close()
        with lock:
            winners.append(got)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert len(winners) == 8
    assert sum(w is not None for w in winners) == 1


def test_a_read_only_store_can_look_at_the_holder(sdir: Path) -> None:
    writer = store.open_store(sdir, create=True)
    assert writer is not None
    with writer:
        assert maintenance.acquire(writer, "reconcile") is not None
    reader = store.open_store(sdir, create=False)
    assert reader is not None
    with reader:
        found = maintenance.holder_of(reader, "reconcile")
        assert found is not None and found.pid == os.getpid()
        assert maintenance.is_held(reader, "reconcile") is True
        assert maintenance.is_held(reader, "prune") is False
