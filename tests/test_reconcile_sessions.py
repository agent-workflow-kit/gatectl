"""``reconcile``'s session sweep, against the fake claude-session (never the real one)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from gatectl import agent, sessionsweep, slots, tmpsweep
from gatectl import reconcile as reconcile_mod
from tests import golden
from tests.agent_util import Fake
from tests.command_util import isolate
from tests.proc_util import Tracker
from tests.reconcile_util import (
    D1,
    D2,
    D3,
    D4,
    FUTURE,
    PAST,
    add_cache,
    add_slot,
    base_config,
    dead_owner,
    live_owner,
    log_events,
    make_tmp,
    reconcile,
    slot_rows,
    tmp_names,
)


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


@pytest.fixture(autouse=True)
def tracked(monkeypatch: pytest.MonkeyPatch, tracker: Tracker) -> None:
    """Every process the sweep starts goes through the tracking gateway."""
    monkeypatch.setattr(
        reconcile_mod, "default_env", lambda: reconcile_mod.Env(gateway=tracker.gateway())
    )


def limits(monkeypatch: pytest.MonkeyPatch, tracker: Tracker, **kw: float) -> None:
    lim = sessionsweep.Limits(**{"kill_grace": 0.5, **kw})
    monkeypatch.setattr(
        reconcile_mod,
        "default_env",
        lambda: reconcile_mod.Env(gateway=tracker.gateway(), limits=lim),
    )


def tag_of(state_dir: Path) -> str:
    return agent.state_tag(state_dir)


def start(
    fake: Fake,
    state_dir: Path,
    decision: str | None,
    *,
    policy: str = "p",
    tag: str | None = None,
    owner: bool = True,
    extra: tuple[str, ...] = (),
) -> str:
    """One gate-check session (a pending run) with the labels gatectl gives it."""
    args: list[str] = []
    skip = False
    for a in fake.session.start_args():
        if skip:
            skip = False
        elif a == "--label":
            skip = True
        else:
            args.append(a)
    labels = [f"policy={policy}", f"state={tag if tag is not None else tag_of(state_dir)}"]
    if owner:
        labels.append("owner=gatectl")
    if decision is not None:
        labels.append(f"decision={decision}")
    labels.extend(extra)
    args[-1:-1] = [x for label in labels for x in ("--label", label)]
    done = fake.session.run(*args)
    assert done.returncode == 0, done.stderr
    return str(done.json["csession_id"])


def finish(fake: Fake, sid: str, tmp_path: Path) -> None:
    """Make the session's run final (it ended and was not forgotten)."""
    run = fake.session.run("stop", sid, "--grace", "1s", "--actor", "test")
    assert run.returncode == 0, run.stderr


def verbs(fake: Fake) -> list[list[str]]:
    return [a for a in fake.argvs() if a[0] in ("stop", "forget") and "auto:gatectl" in a]


def forgotten(fake: Fake) -> list[str]:
    return sorted(r["id"] for r in fake.records() if r["forgotten"])


def cfg(fake: Fake) -> dict[str, Any]:
    return base_config(session_cmd=fake.cmd)


# --- what is swept ---------------------------------------------------------------------------


def test_an_orphaned_session_is_stopped_and_forgotten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    sid = start(fake, state_dir, D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0
    assert doc["sessions_checked"] is True
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (1, 1)
    assert forgotten(fake) == [sid]
    argvs = fake.argvs()
    assert next(a for a in argvs if a[0] == "list") == [
        "list", "--label", "owner=gatectl", "--label", f"state={tag_of(state_dir)}", "--json",
    ]  # fmt: skip
    assert ["stop", sid, "--grace", "2s", "--actor", "auto:gatectl"] in argvs
    assert ["forget", sid, "--actor", "auto:gatectl", "--decision-id", D1] in argvs
    assert argvs.index(["stop", sid, "--grace", "2s", "--actor", "auto:gatectl"]) < argvs.index(
        ["forget", sid, "--actor", "auto:gatectl", "--decision-id", D1]
    )


def test_a_final_session_is_only_forgotten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    sid = start(fake, state_dir, D1)
    finish(fake, sid, tmp_path)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and (doc["sessions_stopped"], doc["sessions_forgotten"]) == (0, 1)
    assert [v[0] for v in verbs(fake) if v[1] == sid] == ["forget"]
    assert forgotten(fake) == [sid]


def test_a_session_with_a_dead_tmp_owner_is_swept_and_the_directory_removed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    sid = start(fake, state_dir, D1)
    make_tmp(state_dir, D1, dead_owner())
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["tmp_removed"] == 1 and doc["sessions_forgotten"] == 1
    assert forgotten(fake) == [sid] and tmp_names(state_dir) == []


def test_a_session_with_a_live_tmp_owner_is_left_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    start(fake, state_dir, D1)
    make_tmp(state_dir, D1, live_owner())
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_checked"] is True
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (0, 0)
    assert verbs(fake) == [] and forgotten(fake) == []


def test_a_session_whose_directory_has_no_readable_owner_waits_ten_minutes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    start(fake, state_dir, D1)
    make_tmp(state_dir, D1, None)  # just created, no owner file
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 0 and verbs(fake) == []
    assert tmp_names(state_dir) == [D1]


def test_a_probe_session_is_swept_like_any_other(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    live = start(fake, state_dir, D1, policy="probe")
    dead = start(fake, state_dir, D2, policy="probe")
    make_tmp(state_dir, D1, live_owner())
    make_tmp(state_dir, D2, dead_owner())
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 1
    assert forgotten(fake) == [dead] and live not in forgotten(fake)


def test_sessions_of_another_owner_or_state_directory_are_never_listed_or_touched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    foreign_owner = start(fake, state_dir, D1, owner=False)
    other_state = start(fake, state_dir, D2, tag="0" * 12)
    no_decision = start(fake, state_dir, None)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 0 and verbs(fake) == []
    assert forgotten(fake) == []
    assert {foreign_owner, other_state, no_decision}  # all still there


# --- hostile labels and list output -------------------------------------------------------


def entry(sid: str, labels: Any, *, live: bool = False, pending: bool = False) -> dict[str, Any]:
    return {"csession_id": sid, "live": live, "pending": pending, "labels": labels}


def inject(tmp_path: Path, fake: Fake, items: list[Any]) -> list[str]:
    """``session_cmd`` that appends fabricated items to the fake's ``list`` output."""
    return patched_many(tmp_path, fake, {"list": {"append_many": items}})


def patched_many(tmp_path: Path, fake: Fake, patch: dict[str, Any]) -> list[str]:
    """Like ``patched_cmd`` with an ``append_many`` that adds several items to ``sessions``."""
    import sys

    script = tmp_path / "wrap_many.py"
    script.write_text(
        "import json, os, subprocess, sys\n"
        "patch = json.loads(os.environ['WRAP_PATCH'])\n"
        "verbs = ('start', 'exec', 'status', 'list', 'stop', 'forget')\n"
        "verb = next(a for a in sys.argv[1:] if a in verbs)\n"
        "done = subprocess.run(sys.argv[1:], capture_output=True)\n"
        "out = done.stdout\n"
        "p = patch.get(verb)\n"
        "if p is not None and 'huge' in p:\n"
        "    out = b'{\"sessions\": [' + b'0,' * p['huge'] + b'0]}'\n"
        "elif p is not None:\n"
        "    obj = json.loads(out)\n"
        "    obj['sessions'] = obj['sessions'] + p['append_many']\n"
        "    out = json.dumps(obj).encode()\n"
        "sys.stdout.buffer.write(out)\n"
        "sys.stderr.buffer.write(done.stderr)\n"
        "sys.exit(done.returncode)\n",
        encoding="utf-8",
    )
    return [
        "/usr/bin/env",
        f"WRAP_PATCH={json.dumps(patch)}",
        sys.executable,
        str(script),
        *fake.cmd,
    ]


@pytest.mark.parametrize(
    "decision",
    [
        "../../etc/passwd",
        "gd-AAAAAAAAAAAA",
        "gd-aaaaaaaaaaa",
        "gd-aaaaaaaaaaaaa",
        "gd-aaaaaaaaaaaa\n",
        "gd-aaaaaaaaaaaa/..",
        "gd-18aaaaaaaaaa",
        "",
        "x" * 100_000,
        "gd-é" + "a" * 11,
        "\x00",
    ],
)
def test_a_decision_label_outside_the_grammar_is_left_alone_and_never_a_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
) -> None:
    fake = Fake(tmp_path)
    tag = tag_of(state_dir)
    labels = ["owner=gatectl", f"state={tag}", f"decision={decision}"]
    asked: list[str] = []
    real = tmpsweep.decision_status

    def spy(state: Path, decision_id: str, **kw: Any) -> str:
        asked.append(decision_id)
        return real(state, decision_id, **kw)

    monkeypatch.setattr(tmpsweep, "decision_status", spy)
    cmd = inject(tmp_path, fake, [entry("cs-bbbbbbbb", labels)])
    code, doc, _ = reconcile(tmp_path, capsys, config=base_config(session_cmd=cmd))
    assert code == 0 and doc["sessions_checked"] is True
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (0, 0)
    assert verbs(fake) == [] and asked == []  # no filesystem look at all


def test_two_decision_labels_are_ambiguous_and_left_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    tag = tag_of(state_dir)
    labels = ["owner=gatectl", f"state={tag}", f"decision={D1}", f"decision={D2}"]
    cmd = inject(tmp_path, fake, [entry("cs-bbbbbbbb", labels)])
    code, doc, _ = reconcile(tmp_path, capsys, config=base_config(session_cmd=cmd))
    assert code == 0 and doc["sessions_forgotten"] == 0 and verbs(fake) == []


def _ours(tag: str) -> list[str]:
    return ["owner=gatectl", f"state={tag}", f"decision={D1}"]


@pytest.mark.parametrize(
    "make_item",
    [
        lambda tag: entry("cs-BBBBBBBB", _ours(tag)),
        lambda tag: entry("../../x", _ours(tag)),
        lambda tag: entry("cs-bbbbbbbb\n", _ours(tag)),
        lambda tag: entry(5, _ours(tag)),  # type: ignore[arg-type]
        lambda tag: entry("cs-bbbbbbbb", "owner=gatectl"),
        lambda tag: entry("cs-bbbbbbbb", [1, 2, 3]),
        lambda tag: entry("cs-bbbbbbbb", [f"decision={D1}"]),  # no owner label
        lambda tag: entry("cs-bbbbbbbb", ["owner=gatectl", f"decision={D1}"]),  # no state tag
        lambda tag: entry("cs-bbbbbbbb", [f"decision={D1}"] * 500),
        lambda tag: 7,
        lambda tag: None,
        lambda tag: "x",
        lambda tag: [],
    ],
)
def test_a_listing_entry_that_is_not_ours_in_every_respect_is_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, make_item: Any
) -> None:
    fake = Fake(tmp_path)
    cmd = inject(tmp_path, fake, [make_item(tag_of(state_dir))])
    code, doc, _ = reconcile(tmp_path, capsys, config=base_config(session_cmd=cmd))
    assert code == 0 and doc["sessions_checked"] is True
    assert verbs(fake) == [] and doc["sessions_forgotten"] == 0


def test_a_tmp_entry_that_is_a_link_keeps_its_session(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    start(fake, state_dir, D1)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "owner").write_text(json.dumps(dead_owner()))
    (state_dir / "tmp").mkdir(parents=True, mode=0o700)
    os.symlink(elsewhere, state_dir / "tmp" / D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 0 and verbs(fake) == []
    assert (elsewhere / "owner").exists()


def test_at_most_the_per_run_cap_of_sessions_is_touched(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = Fake(tmp_path)
    for decision in (D1, D2, D3, D4):
        start(fake, state_dir, decision)
    monkeypatch.setattr(sessionsweep, "MAX_SESSIONS", 3)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 3
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))  # the next run finishes it
    assert code == 0 and doc["sessions_forgotten"] == 1


# --- failures ---------------------------------------------------------------------------------


@pytest.mark.parametrize("behavior", ["fail:1", "fail:12", "garbage", "json_wrong", "empty"])
def test_a_failing_list_ends_the_sweep_with_exit_12_after_the_other_steps(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, behavior: str
) -> None:
    fake = Fake(tmp_path)
    start(fake, state_dir, D1)
    add_slot(state_dir, decision=D2, live=False)
    add_cache(state_dir, "k", PAST)
    fake.env["FAKE_CS_BEHAVIOR_LIST"] = behavior
    code, doc, err = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 12
    assert doc["sessions_checked"] is False
    assert (doc["slots_freed"], doc["cache_expired"]) == (1, 1)  # the rest was done and reported
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (0, 0)
    assert err.startswith("gatectl: failed:") and err.count("\n") <= 1
    assert verbs(fake) == [] and slot_rows(state_dir) == []
    events = log_events(state_dir)
    assert any(e["event"] == "reconcile" and e["level"] == "warn" for e in events)


def test_a_list_that_hangs_is_cut_off_and_is_exit_12(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    limits(monkeypatch, tracker, list_timeout=1.0)
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_LIST="hang", FAKE_CS_HANG_MAX="30")
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 12 and doc["sessions_checked"] is False


def test_a_huge_list_output_is_not_trusted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    cmd = patched_many(tmp_path, fake, {"list": {"huge": 2_000_000}})
    code, doc, _ = reconcile(tmp_path, capsys, config=base_config(session_cmd=cmd))
    assert code == 12 and doc["sessions_checked"] is False


def test_a_failed_stop_leaves_the_session_unforgotten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_STOP="fail:1")
    sid = start(fake, state_dir, D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_checked"] is True
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (0, 0)
    assert [v[0] for v in verbs(fake) if v[1] == sid] == ["stop"]
    warn = [e for e in log_events(state_dir) if e["event"] == "warning"]
    assert [w["data"]["code"] for w in warn] == ["session_stop_failed"]
    assert warn[0]["decision_id"] == D1


def test_a_stop_that_leaves_the_run_live_is_not_followed_by_a_forget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_STOP="ended_false")
    start(fake, state_dir, D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 0
    assert "forget" not in [v[0] for v in verbs(fake)]


def test_a_failed_forget_is_reported_and_counted_as_not_forgotten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_FORGET="fail:1")
    start(fake, state_dir, D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and (doc["sessions_stopped"], doc["sessions_forgotten"]) == (1, 0)
    codes = [e["data"]["code"] for e in log_events(state_dir) if e["event"] == "warning"]
    assert codes == ["session_forget_failed"]


def test_a_hung_stop_is_bounded_and_its_group_killed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    limits(monkeypatch, tracker, stop_timeout=1.0)
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_STOP="hang_ignore_term", FAKE_CS_HANG_MAX="60")
    start(fake, state_dir, D1)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_stopped"] == 0 and doc["sessions_forgotten"] == 0
    # the tracker fixture fails the test if the call's process outlived it


def test_the_default_limits_are_the_documented_ones() -> None:
    lim = sessionsweep.Limits()
    assert (lim.list_timeout, lim.stop_timeout, lim.forget_timeout) == (5.0, 15.0, 5.0)
    assert sessionsweep.MAX_SESSIONS == 100


# --- dry run ---------------------------------------------------------------------------------


def test_a_dry_run_lists_but_never_stops_or_forgets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    sid = start(fake, state_dir, D1)
    done = start(fake, state_dir, D2)
    finish(fake, done, tmp_path)
    live = start(fake, state_dir, D3)
    make_tmp(state_dir, D3, live_owner())
    code, doc, _ = reconcile(tmp_path, capsys, "--dry-run", config=cfg(fake))
    assert code == 0 and doc["dry_run"] is True and doc["sessions_checked"] is True
    assert (doc["sessions_stopped"], doc["sessions_forgotten"]) == (1, 2)
    assert verbs(fake) == [] and forgotten(fake) == []
    assert live and sid


def test_a_dry_run_with_a_failing_list_is_exit_12_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_LIST="fail:1")
    code, doc, _ = reconcile(tmp_path, capsys, "--dry-run", config=cfg(fake))
    assert code == 12 and doc["sessions_checked"] is False


# --- the golden output -----------------------------------------------------------------------


def test_the_golden_output_is_printed_byte_for_byte(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.command_util import config_file, run

    fake = Fake(tmp_path)
    make_tmp(state_dir, D1, dead_owner())
    add_cache(state_dir, "a", PAST)
    add_cache(state_dir, "b", PAST)
    add_cache(state_dir, "c", FUTURE)
    add_slot(state_dir, decision="gd-4k2m7q5x3a2b", live=True, expires=PAST, pid=4242)
    real = slots.holder_alive
    monkeypatch.setattr(
        slots, "holder_alive", lambda pid, *a: True if pid == 4242 else real(pid, *a)
    )
    path = config_file(tmp_path, cfg(fake))
    code, out, _ = run(capsys, ["reconcile", "--json", "--config", path])
    assert code == 0
    golden.assert_output("reconcile", out)


# --- review round 1 ----------------------------------------------------------------------------


def test_a_session_listed_three_times_is_swept_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    fake = Fake(tmp_path)
    sid = start(fake, state_dir, D1)
    dup = entry(sid, _ours(tag_of(state_dir)))
    cmd = inject(tmp_path, fake, [dup, dup])
    code, doc, _ = reconcile(tmp_path, capsys, config=base_config(session_cmd=cmd))
    assert code == 0 and (doc["sessions_stopped"], doc["sessions_forgotten"]) == (1, 1)
    assert [v[0] for v in verbs(fake)] == ["stop", "forget"]


def test_failing_stops_do_not_use_up_the_per_run_cap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = Fake(tmp_path, FAKE_CS_BEHAVIOR_STOP="fail:1")
    for decision in (D1, D2, D3, D4):
        start(fake, state_dir, decision)
    monkeypatch.setattr(sessionsweep, "MAX_SESSIONS", 2)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 0
    assert len([v for v in verbs(fake) if v[0] == "stop"]) == 4


def test_the_session_sweep_stops_at_its_time_budget_with_a_warning(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    tracker: Tracker,
) -> None:
    fake = Fake(tmp_path)

    def clock() -> float:
        # 0 until the first forget, then past the budget; extra reads change nothing
        return 10_000.0 if any(v[0] == "forget" for v in verbs(fake)) else 0.0

    env = reconcile_mod.Env(gateway=tracker.gateway(), monotonic=clock)
    monkeypatch.setattr(reconcile_mod, "default_env", lambda: env)
    for decision in (D1, D2, D3):
        start(fake, state_dir, decision)
    code, doc, _ = reconcile(tmp_path, capsys, config=cfg(fake))
    assert code == 0 and doc["sessions_forgotten"] == 1
    codes = [e["data"]["code"] for e in log_events(state_dir) if e["event"] == "warning"]
    assert codes == ["session_budget"]
