"""``reconcile``'s sweep of ``tmp/``: dead owners removed, live ones never touched."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from gatectl import procinfo, tmpsweep, tmptree

LIVE = "gd-aaaaaaaaaaaa"
DEAD = "gd-bbbbbbbbbbbb"
OTHER = "gd-cccccccccccc"
HOOK_DEAD = "hook-0123456789abcdef"
HOOK_LIVE = "hook-fedcba9876543210"


@pytest.fixture
def state(tmp_path: Path) -> Path:
    path = tmp_path / "state" / "gatectl"
    path.mkdir(parents=True, mode=0o700)
    (path / "tmp").mkdir(mode=0o700)
    return path


def dead_owner() -> dict[str, Any]:
    # This very pid with another start time: a reused pid, so dead.
    return {"pid": os.getpid(), "start": "1", "boot_id": procinfo.boot_id()}


def live_owner() -> dict[str, Any]:
    return {
        "pid": os.getpid(),
        "start": procinfo.start_time(os.getpid()),
        "boot_id": procinfo.boot_id(),
    }


def make(state: Path, name: str, owner: Any = None, *, raw: bytes | None = None) -> Path:
    d = state / "tmp" / name
    d.mkdir(mode=0o700)
    if raw is not None:
        (d / "owner").write_bytes(raw)
    elif owner is not None:
        (d / "owner").write_text(json.dumps(owner))
    return d


def names(state: Path) -> list[str]:
    return sorted(os.listdir(state / "tmp"))


def sweep(state: Path, *, dry_run: bool = False, late: float = 0.0) -> tmpsweep.SweepResult:
    return tmpsweep.sweep(state, dry_run=dry_run, now=time.time() + late)


def test_a_dead_owners_directories_go_and_a_live_ones_stay(state: Path) -> None:
    make(state, LIVE, live_owner())
    make(state, DEAD, dead_owner())
    make(state, HOOK_LIVE, live_owner())
    hook = make(state, HOOK_DEAD, dead_owner())
    (hook / "payload.json").write_text("{}")
    result = sweep(state)
    assert result.removed == 2
    assert names(state) == [LIVE, HOOK_LIVE]
    assert result.refusals == []


def test_the_directory_of_a_real_check_in_this_process_is_left(state: Path) -> None:
    tmptree.create_decision_dir(state, LIVE)
    tmptree.make_script_dir(state / "tmp" / LIVE, 1)
    assert sweep(state, late=5000).removed == 0
    assert (state / "tmp" / LIVE / "owner").exists()


def test_a_nested_tree_with_readonly_dirs_is_removed(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    (d / "s-1" / "a" / "b").mkdir(parents=True)
    (d / "s-1" / "a" / "b" / "f").write_text("x")
    (d / "s-1" / "a").chmod(0o500)
    (d / "prompt.md").write_text("p")
    assert sweep(state).removed == 1
    assert names(state) == []


def test_a_link_inside_is_unlinked_not_entered(state: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "canary").write_text("keep")
    d = make(state, DEAD, dead_owner())
    os.symlink(outside, d / "dirlink")
    os.symlink(outside / "canary", d / "filelink")
    os.symlink("/nonexistent/x", d / "dangling")
    assert sweep(state).removed == 1
    assert names(state) == []
    assert (outside / "canary").read_text() == "keep"


def test_a_fifo_inside_leaves_the_directory_and_is_reported(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    os.mkfifo(d / "pipe")
    result = sweep(state)
    assert result.removed == 0
    assert names(state) == [DEAD]
    assert (d / "owner").exists()  # the owner goes last, so the next run still knows it is dead
    [refusal] = result.refusals
    assert (refusal.code, refusal.name) == ("tmp_refused", DEAD)


def test_a_socket_inside_is_refused_too(state: Path) -> None:
    import socket

    d = make(state, DEAD, dead_owner())
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(f"/proc/self/fd/{dfd}/sock")  # short: a socket path is limited to ~100 bytes
    finally:
        s.close()
        os.close(dfd)
    assert sweep(state).removed == 0
    assert names(state) == [DEAD]


def test_a_tree_deeper_than_the_cap_is_refused_and_a_shallow_one_is_not(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for _ in range(tmptree.MAX_DEPTH + 5):
            os.mkdir("d", 0o700, dir_fd=fd)
            nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nxt
    finally:
        os.close(fd)
    result = sweep(state)
    assert result.removed == 0 and names(state) == [DEAD]
    assert [r.code for r in result.refusals] == ["tmp_refused"]
    assert len(result.refusals[0].reason) <= 400


def test_a_huge_flat_tree_is_removed(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    for i in range(3000):
        (d / f"f{i}").write_bytes(b"")
    assert sweep(state).removed == 1
    assert names(state) == []


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"",
        b"[]",
        b'{"pid": 1}',
        b'{"pid": true, "start": "1", "boot_id": "b"}',
        b'{"pid": "7", "start": "1", "boot_id": "b"}',
        b'{"pid": 0, "start": "1", "boot_id": "b"}',
        b'{"pid": 1, "start": "1", "boot_id": "b", "x": 1}',
        b"\xff\xfe\x00",
        b"x" * 1_000_000,
        b'{"pid": 1, "start": "1", "boot_id": "' + b"b" * 100_000 + b'"}',
        b'{"pid": 1, "start": "1", "boot_id": "b", "pid": 2}',
    ],
)
def test_an_unreadable_owner_counts_as_dead_only_after_ten_minutes(state: Path, raw: bytes) -> None:
    make(state, DEAD, raw=raw)
    assert sweep(state).removed == 0  # just created
    assert names(state) == [DEAD]
    assert sweep(state, late=601).removed == 1
    assert names(state) == []


def test_a_directory_with_no_owner_follows_the_same_ten_minutes(state: Path) -> None:
    make(state, DEAD)
    assert sweep(state, late=599).removed == 0
    assert sweep(state, late=601).removed == 1


def test_an_owner_that_is_a_link_is_not_followed_and_not_trusted(
    state: Path, tmp_path: Path
) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(dead_owner()))
    d = make(state, DEAD)
    os.symlink(target, d / "owner")
    assert sweep(state).removed == 0  # a link is no owner: young
    assert sweep(state, late=601).removed == 1
    assert target.exists()  # only the link went


def test_an_owner_that_is_a_fifo_does_not_hang_the_sweep(state: Path) -> None:
    d = make(state, DEAD)
    os.mkfifo(d / "owner")
    assert sweep(state).removed == 0
    assert sweep(state, late=601).removed == 0  # the removal refuses a fifo; nothing hangs
    assert names(state) == [DEAD]


def test_a_live_owner_whose_directory_was_made_unreadable_is_repaired_and_kept(
    state: Path,
) -> None:
    d = make(state, LIVE, live_owner())
    d.chmod(0)
    result = sweep(state, late=5000)
    assert result.removed == 0
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o700
    assert (d / "owner").exists()


def test_a_dead_unreadable_directory_is_removed(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    d.chmod(0)
    assert sweep(state).removed == 1
    assert names(state) == []


def test_a_dry_run_changes_nothing_not_even_a_mode(state: Path) -> None:
    make(state, DEAD, dead_owner())
    locked = make(state, OTHER, dead_owner())
    locked.chmod(0)
    result = sweep(state, dry_run=True)
    assert result.removed == 1  # the readable one; the unreadable one is young without a read
    assert names(state) == [DEAD, OTHER]
    assert stat.S_IMODE(os.lstat(locked).st_mode) == 0
    locked.chmod(0o700)


def test_an_owner_without_a_start_time_is_judged_by_its_pid(state: Path) -> None:
    make(state, LIVE, {"pid": os.getpid(), "start": None, "boot_id": procinfo.boot_id()})
    make(state, DEAD, {"pid": 2**30, "start": None, "boot_id": procinfo.boot_id()})
    assert sweep(state).removed == 1
    assert names(state) == [LIVE]


def test_an_owner_from_another_boot_is_dead(state: Path) -> None:
    make(state, DEAD, {**live_owner(), "boot_id": "an-earlier-boot"})
    assert sweep(state).removed == 1


@pytest.mark.parametrize(
    "name",
    ["junk", "gd-ABCDEFGHIJKL", "gd-aaaaaaaaaaa", "hook-xyz", "..data", "a\nb", "é", "x" * 250],
)
def test_an_entry_with_an_unexpected_name_is_left_and_reported_without_its_name(
    state: Path, name: str
) -> None:
    (state / "tmp" / name).mkdir(mode=0o700)
    result = sweep(state, late=5000)
    assert result.removed == 0
    assert (state / "tmp" / name).is_dir()
    [refusal] = result.refusals
    assert refusal.code == "tmp_unexpected_entry" and refusal.name is None


def test_a_plain_file_in_a_decision_name_is_refused(state: Path) -> None:
    (state / "tmp" / DEAD).write_text("x")
    result = sweep(state)
    assert result.removed == 0 and (state / "tmp" / DEAD).is_file()
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_a_link_in_a_decision_name_is_left_and_its_target_untouched(
    state: Path, tmp_path: Path
) -> None:
    target = tmp_path / "victim"
    target.mkdir()
    (target / "owner").write_text(json.dumps(dead_owner()))
    (target / "keep").write_text("k")
    os.symlink(target, state / "tmp" / DEAD)
    result = sweep(state, late=5000)
    assert result.removed == 0
    assert (target / "keep").read_text() == "k"
    assert os.path.islink(state / "tmp" / DEAD)
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_the_hook_lock_files_are_never_touched_or_reported(state: Path) -> None:
    lock = state / "tmp" / "hook-slot-3.lock"
    lock.write_text("")
    result = sweep(state, late=5000)
    assert lock.exists() and result.refusals == [] and result.removed == 0


def test_a_directory_of_another_user_is_refused(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = make(state, DEAD, dead_owner())
    ino = os.lstat(d).st_ino
    monkeypatch.setattr(tmpsweep, "_owned", lambda info: info.st_ino != ino)
    result = sweep(state)
    assert result.removed == 0 and names(state) == [DEAD]
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_a_directory_on_another_device_is_refused(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = make(state, DEAD, dead_owner())
    ino = os.lstat(d).st_ino
    monkeypatch.setattr(
        tmpsweep, "_device", lambda info: info.st_dev + 1 if info.st_ino == ino else info.st_dev
    )
    result = sweep(state)
    assert result.removed == 0 and names(state) == [DEAD]
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_a_missing_tmp_directory_is_nothing_to_do(tmp_path: Path) -> None:
    assert tmpsweep.sweep(tmp_path / "nostate", dry_run=False).removed == 0
    (tmp_path / "bare").mkdir(mode=0o700)
    assert tmpsweep.sweep(tmp_path / "bare", dry_run=False).removed == 0


def test_a_tmp_that_is_a_link_is_refused_and_nothing_behind_it_is_touched(
    tmp_path: Path,
) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    victim = elsewhere / DEAD
    victim.mkdir()
    (victim / "owner").write_text(json.dumps(dead_owner()))
    os.symlink(elsewhere, state / "tmp")
    result = tmpsweep.sweep(state, dry_run=False)
    assert result.removed == 0 and victim.is_dir()
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_many_entries_are_bounded(state: Path) -> None:
    for i in range(tmpsweep.MAX_ENTRIES + 10):
        (state / "tmp" / f"junk-{i}").write_text("")
    result = sweep(state)
    assert result.removed == 0
    assert result.truncated is True


# --- the answer the session sweep needs -------------------------------------------------------


def test_the_status_of_a_decision_directory(state: Path) -> None:
    make(state, LIVE, live_owner())
    make(state, DEAD, dead_owner())
    make(state, OTHER, raw=b"garbage")
    assert tmpsweep.decision_status(state, LIVE) == "live"
    assert tmpsweep.decision_status(state, DEAD) == "dead"
    assert tmpsweep.decision_status(state, OTHER) == "young"
    assert tmpsweep.decision_status(state, OTHER, now=time.time() + 700) == "dead"
    assert tmpsweep.decision_status(state, "gd-dddddddddddd") == "gone"


def test_the_status_of_a_link_or_a_bad_id_is_never_dead_or_gone(
    state: Path, tmp_path: Path
) -> None:
    target = tmp_path / "t"
    target.mkdir()
    os.symlink(target, state / "tmp" / DEAD)
    assert tmpsweep.decision_status(state, DEAD) == "refused"
    for bad in ["../x", "gd-AAAAAAAAAAAA", "gd-aaaaaaaaaaaa\n", "", "gd-aaaaaaaaaaaa/.."]:
        assert tmpsweep.decision_status(state, bad) == "refused"


def test_the_status_without_a_tmp_directory_is_gone(tmp_path: Path) -> None:
    assert tmpsweep.decision_status(tmp_path / "none", DEAD) == "gone"


# --- review round 1 ------------------------------------------------------------------------


def _owner_open_fails(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    real = os.open

    def fake(path: Any, *args: Any, **kwargs: Any) -> int:
        if path == "owner" and kwargs.get("dir_fd") is not None:
            raise OSError(code, os.strerror(code))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", fake)


@pytest.mark.parametrize("dry_run", [True, False])
def test_an_owner_that_cannot_be_opened_for_a_reason_other_than_absence_is_never_dead(
    state: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool
) -> None:
    import errno

    d = make(state, LIVE, live_owner())  # a live owner whose file cannot be opened right now
    old = time.time() - 5000
    os.utime(d, (old, old))
    _owner_open_fails(monkeypatch, errno.EMFILE)
    result = sweep(state, dry_run=dry_run, late=5000)
    assert result.removed == 0
    assert names(state) == [LIVE]
    assert (d / "owner").exists()
    [refusal] = result.refusals
    assert (refusal.code, refusal.name) == ("tmp_refused", LIVE)
    assert tmpsweep.decision_status(state, LIVE, now=time.time() + 5000) not in ("gone", "dead")


def test_an_entry_swapped_after_it_was_judged_is_not_removed(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = make(state, DEAD, dead_owner())
    real = tmptree.remove_tree_at

    def swap(*args: Any, **kwargs: Any) -> None:
        d.rename(state / "tmp" / "aside")
        new = make(state, DEAD, dead_owner())  # dead too: only the identity check can refuse it
        (new / "canary").write_text("keep")
        real(*args, **kwargs)

    monkeypatch.setattr(tmptree, "remove_tree_at", swap)
    result = sweep(state)
    assert result.removed == 0
    assert (state / "tmp" / DEAD / "canary").read_text() == "keep"
    [refusal] = result.refusals
    assert refusal.code == "tmp_refused"
    assert "changed since it was judged" in refusal.reason


def test_remove_tree_at_refuses_a_directory_that_is_not_the_one_expected(state: Path) -> None:
    d = make(state, DEAD, dead_owner())
    (d / "canary").write_text("keep")
    fd = os.open(state / "tmp", os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(tmptree.UnsafeTree, match="changed since it was judged"):
            tmptree.remove_tree_at(fd, DEAD, DEAD, expect=(0, 0))
    finally:
        os.close(fd)
    assert (d / "canary").read_text() == "keep"


def test_a_socket_as_owner_is_no_owner_and_the_directory_is_judged_dead(state: Path) -> None:
    import socket

    d = make(state, DEAD)
    sock = socket.socket(socket.AF_UNIX)
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        sock.bind(f"/proc/self/fd/{dfd}/owner")  # a short path: the real one is too long to bind
        assert sweep(state).removed == 0  # young
        assert tmpsweep.decision_status(state, DEAD, now=time.time() + 601) == "dead"
        assert sweep(state, dry_run=True, late=601).removed == 1  # judged dead, not UNKNOWN
        # A real run then refuses to delete the socket itself (as for a FIFO): refused, not stuck.
        [refusal] = sweep(state, late=601).refusals
        assert "unexpected file type" in refusal.reason
    finally:
        sock.close()
        os.close(dfd)
    assert names(state) == [DEAD]


def test_an_owner_that_became_live_after_it_was_judged_keeps_the_directory(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = make(state, DEAD, dead_owner())
    real = tmptree.remove_tree_at

    def revive(*args: Any, **kwargs: Any) -> None:
        (d / "owner").write_text(json.dumps(live_owner()))
        (d / "canary").write_text("keep")
        real(*args, **kwargs)

    monkeypatch.setattr(tmptree, "remove_tree_at", revive)
    result = sweep(state)
    assert result.removed == 0
    assert (d / "canary").read_text() == "keep"
    assert [r.code for r in result.refusals] == ["tmp_refused"]


def test_a_tmp_directory_swapped_for_a_link_after_judging_touches_nothing_outside(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    victim = outside / DEAD
    victim.mkdir(mode=0o700)
    (victim / "owner").write_text(json.dumps(dead_owner()))
    (victim / "canary").write_text("keep")
    make(state, DEAD, dead_owner())
    real = tmptree.remove_tree_at

    def swap(*args: Any, **kwargs: Any) -> None:
        (state / "tmp").rename(state / "tmp-aside")
        os.symlink(outside, state / "tmp")
        real(*args, **kwargs)

    monkeypatch.setattr(tmptree, "remove_tree_at", swap)
    sweep(state)
    assert (victim / "canary").read_text() == "keep"
    assert (victim / "owner").exists()


def test_a_dry_run_counts_a_directory_a_real_run_refuses(state: Path) -> None:
    d = make(state, DEAD)
    os.mkfifo(d / "owner")  # no usable owner, old enough: dead for the judgment
    assert sweep(state, dry_run=True, late=601).removed == 1  # an upper bound
    real = sweep(state, late=601)
    assert real.removed == 0
    assert [r.code for r in real.refusals] == ["tmp_refused"]
    assert names(state) == [DEAD]


def test_an_unreadable_directory_is_young_in_a_dry_run_so_its_session_is_kept(
    state: Path,
) -> None:
    d = make(state, DEAD, dead_owner())
    d.chmod(0)
    try:
        late = time.time() + 5000
        assert tmpsweep.decision_status(state, DEAD, now=late) == "young"
        assert sweep(state, dry_run=True, late=5000).removed == 0
    finally:
        d.chmod(0o700)


def test_the_ten_minutes_ignore_a_ctime_bump_so_dry_and_real_runs_agree(state: Path) -> None:
    d = make(state, DEAD)
    old = time.time() - 1000
    os.utime(d, (old, old))
    d.chmod(0o700)  # ctime is now; the directory was created long ago
    assert sweep(state, dry_run=True).removed == 1
    assert sweep(state).removed == 1


def test_an_old_ownerless_mode_000_directory_is_removed_in_the_same_real_run(
    state: Path,
) -> None:
    d = make(state, DEAD)
    old = time.time() - 1000
    os.utime(d, (old, old))
    d.chmod(0)
    assert sweep(state).removed == 1
    assert names(state) == []
