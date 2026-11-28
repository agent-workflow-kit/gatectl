"""``gatectl reconcile``: slots, cache, ``tmp/``, the lease, the log event (no session sweep here:
``session_cmd`` does not resolve in these tests; see test_reconcile_sessions.py)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from gatectl import slots
from tests import schema_util
from tests.command_util import isolate
from tests.reconcile_util import (
    D1,
    D2,
    D3,
    FUTURE,
    PAST,
    add_cache,
    add_slot,
    base_config,
    cache_keys,
    dead_owner,
    live_owner,
    log_events,
    make_tmp,
    meta,
    put_meta,
    reconcile,
    slot_rows,
    tmp_names,
)

ZERO = {
    "dry_run": False,
    "already_running": False,
    "sessions_checked": False,
    "slots_freed": 0,
    "sessions_stopped": 0,
    "sessions_forgotten": 0,
    "tmp_removed": 0,
    "cache_expired": 0,
    "overdue": 0,
    "overdue_holders": [],
}


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


def test_an_empty_state_reconciles_to_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc == ZERO
    assert log_events(state_dir) == []  # nothing happened: nothing logged under cron


def test_dead_slots_are_freed_and_live_ones_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    add_slot(state_dir, decision=D2, live=True)
    add_slot(state_dir, decision=D3, live=False)
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["slots_freed"] == 2
    assert slot_rows(state_dir) == [(D2,)]


def test_a_row_nobody_can_recognise_is_freed_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=True)
    add_slot(state_dir, decision="../../etc", live=True)
    add_slot(state_dir, decision=D2, pid=-4)
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["slots_freed"] == 2
    assert slot_rows(state_dir) == [(D1,)]


def test_an_overdue_live_holder_is_reported_and_never_freed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=True, expires=PAST)
    add_slot(state_dir, decision=D2, live=True, expires=FUTURE)
    add_slot(state_dir, decision=D3, live=False, expires=PAST)  # dead: freed, not overdue
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0
    assert doc["overdue"] == 1 and doc["slots_freed"] == 1
    assert doc["overdue_holders"] == [{"decision_id": D1, "pid": os.getpid()}]
    assert slot_rows(state_dir) == [(D1,), (D2,)]
    [event] = log_events(state_dir)
    assert event["event"] == "reconcile" and event["data"]["overdue"] == 1
    assert event["data"]["overdue_holders"] == [{"decision_id": D1, "pid": os.getpid()}]


def test_the_overdue_holder_list_is_bounded_but_the_count_is_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    for _ in range(130):
        add_slot(state_dir, decision=D1, live=True, expires=PAST)
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["overdue"] == 130 and len(doc["overdue_holders"]) == 100


def test_expired_cache_rows_are_deleted_and_current_ones_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_cache(state_dir, "k1", PAST)
    add_cache(state_dir, "k2", PAST)
    add_cache(state_dir, "k3", FUTURE)
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["cache_expired"] == 2
    assert cache_keys(state_dir) == ["k3"]


def test_tmp_directories_of_dead_owners_are_removed_and_live_ones_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    make_tmp(state_dir, D1, dead_owner())
    make_tmp(state_dir, D2, live_owner())
    make_tmp(state_dir, "hook-0123456789abcdef", dead_owner())
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["tmp_removed"] == 2
    assert tmp_names(state_dir) == [D2]


def test_a_refused_tree_is_logged_as_a_warning_and_left(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    d = make_tmp(state_dir, D1, dead_owner())
    os.mkfifo(d / "pipe")
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["tmp_removed"] == 0
    assert tmp_names(state_dir) == [D1]
    warnings = [e for e in log_events(state_dir) if e["event"] == "warning"]
    assert len(warnings) == 1
    assert warnings[0]["level"] == "warn"
    assert warnings[0]["data"]["code"] == "tmp_refused"
    assert warnings[0]["data"]["name"] == D1
    for event in log_events(state_dir):
        schema_util.assert_valid("log", event)


def test_a_foreign_name_in_tmp_is_reported_without_echoing_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    make_tmp(state_dir, "evil‮\nname", dead_owner())
    code, _, err = reconcile(tmp_path, capsys)
    assert code == 0
    text = (state_dir / "log.jsonl").read_text()
    assert "evil" not in text and "evil" not in err
    [event] = log_events(state_dir)
    assert event["data"]["code"] == "tmp_unexpected_entry"


def test_the_reconcile_event_carries_the_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1)
    add_cache(state_dir, "k", PAST)
    make_tmp(state_dir, D2, dead_owner())
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0
    [event] = log_events(state_dir)
    schema_util.assert_valid("log", event)
    assert event["event"] == "reconcile" and event["level"] == "info"
    for key in ("slots_freed", "tmp_removed", "cache_expired", "overdue", "sessions_checked"):
        assert event["data"][key] == doc[key]


# --- --dry-run ------------------------------------------------------------------------------


def test_a_dry_run_reports_the_counts_and_changes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    add_slot(state_dir, decision=D2, live=True, expires=PAST)
    add_cache(state_dir, "k1", PAST)
    add_cache(state_dir, "k2", FUTURE)
    d = make_tmp(state_dir, D3, dead_owner())
    (d / "f").write_text("x")
    log_before = (state_dir / "log.jsonl").exists()
    code, doc, _ = reconcile(tmp_path, capsys, "--dry-run")
    assert code == 0
    assert doc["dry_run"] is True
    assert (doc["slots_freed"], doc["cache_expired"], doc["tmp_removed"]) == (1, 1, 1)
    assert doc["overdue"] == 1 and doc["overdue_holders"][0]["decision_id"] == D2
    assert slot_rows(state_dir) == [(D1,), (D2,)]
    assert cache_keys(state_dir) == ["k1", "k2"]
    assert tmp_names(state_dir) == [D3] and (d / "f").exists() and (d / "owner").exists()
    assert meta(state_dir, "lease:reconcile") is None  # a dry run takes no lease
    assert (state_dir / "log.jsonl").exists() == log_before  # and logs nothing


def test_a_dry_run_without_any_state_creates_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    code, doc, _ = reconcile(tmp_path, capsys, "--dry-run")
    assert code == 0 and doc == {**ZERO, "dry_run": True}
    assert not state_dir.exists()


def test_a_dry_run_counts_unrecognisable_slot_rows_like_the_real_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision="not-an-id", live=True)
    add_slot(state_dir, decision=D1, live=False)
    _, dry, _ = reconcile(tmp_path, capsys, "--dry-run")
    _, real, _ = reconcile(tmp_path, capsys)
    assert dry["slots_freed"] == real["slots_freed"] == 2


# --- the lease ------------------------------------------------------------------------------


def holder(pid: int, start: str, boot: str) -> str:
    return json.dumps({"pid": pid, "start": start, "boot_id": boot})


def test_a_live_holder_means_already_running_and_nothing_is_done(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    add_cache(state_dir, "k", PAST)
    make_tmp(state_dir, D2, dead_owner())
    live = live_owner()
    put_meta(state_dir, "lease:reconcile", holder(live["pid"], live["start"], live["boot_id"]))
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0
    assert doc == {**ZERO, "already_running": True}
    assert slot_rows(state_dir) == [(D1,)] and cache_keys(state_dir) == ["k"]
    assert tmp_names(state_dir) == [D2]
    assert meta(state_dir, "lease:reconcile") == holder(
        live["pid"], live["start"], live["boot_id"]
    )  # not released by the loser
    assert [e for e in log_events(state_dir) if e["event"] == "reconcile"] == []


def test_a_dry_run_also_reports_already_running(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    live = live_owner()
    put_meta(state_dir, "lease:reconcile", holder(live["pid"], live["start"], live["boot_id"]))
    add_slot(state_dir, decision=D1, live=False)
    code, doc, _ = reconcile(tmp_path, capsys, "--dry-run")
    assert code == 0 and doc["already_running"] is True and doc["slots_freed"] == 0


def test_a_dead_holder_is_taken_over_and_the_lease_is_released(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    put_meta(state_dir, "lease:reconcile", holder(os.getpid(), "1", live_owner()["boot_id"]))
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["already_running"] is False and doc["slots_freed"] == 1
    assert meta(state_dir, "lease:reconcile") is None


def test_the_prune_lease_does_not_block_reconcile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    live = live_owner()
    put_meta(state_dir, "lease:prune", holder(live["pid"], live["start"], live["boot_id"]))
    code, doc, _ = reconcile(tmp_path, capsys)
    assert code == 0 and doc["already_running"] is False


def test_the_lease_is_released_when_the_run_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gatectl import tmpsweep

    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(tmpsweep, "sweep", boom)
    code, _, _ = reconcile(tmp_path, capsys)
    assert code == 1  # an internal error envelope
    assert meta(state_dir, "lease:reconcile") is None


# --- config and identity --------------------------------------------------------------------


def test_a_broken_shared_config_is_a_config_error_before_anything_is_done(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    code, doc, err = reconcile(tmp_path, capsys, config={"session_cmd": 5, "policies": {}})
    assert code == 2 and "session_cmd" in json.dumps(doc["error"])
    assert slot_rows(state_dir) == [(D1,)]


@pytest.mark.parametrize("name", ["bad\x1b[31m\nname", "‮evil", "x" * 5000 + "ZZSECRETZZ"])
def test_a_hostile_me_name_never_reaches_the_output_or_the_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, name: str
) -> None:
    add_slot(state_dir, decision=D1, live=False)
    code, doc, err = reconcile(tmp_path, capsys, config=base_config(me={"name": name}))
    if code == 2:  # a name over the length cap is a config error; nothing may echo it either
        assert "ZZSECRET" not in err + json.dumps(doc)
        return
    assert code == 0 and doc["slots_freed"] == 1
    needle = name[:12]
    for text in (json.dumps(doc), err, (state_dir / "log.jsonl").read_text()):
        assert needle not in text
    assert (
        not (state_dir / "audit.jsonl").exists()
        or "evil" not in (state_dir / "audit.jsonl").read_text()
    )


def test_the_command_prints_a_human_form_without_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    from tests.command_util import config_file, run

    add_slot(state_dir, decision=D1, live=False)
    cfg = config_file(tmp_path, base_config())
    code, out, _ = run(capsys, ["reconcile", "--config", cfg])
    assert code == 0 and "1" in out and "slot" in out
    assert out.count("\n") >= 1 and "{" not in out


def test_count_dead_matches_purge_dead(state_dir: Path) -> None:
    from tests.reconcile_util import open_state

    add_slot(state_dir, decision=D1, live=False)
    add_slot(state_dir, decision=D2, live=True)
    add_slot(state_dir, decision="junk", live=True)
    with open_state(state_dir) as s:
        assert slots.count_dead(s) == 2
        assert slots.purge_dead(s) == 2
        assert slots.count_dead(s) == 0
