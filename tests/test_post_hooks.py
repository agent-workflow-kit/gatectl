"""``post-outcome`` and ``post-state-change`` (#31), in process, against real ``sh -c`` hooks.

Each hook writes what it saw under a directory of the test; the command runs through ``main`` so
the awaited hooks have ended when it returns.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from gatectl.cli import main
from tests import golden_hooks, schema_util
from tests.command_util import isolate, rule
from tests.history_util import put_decision
from tests.outcome_util import AUTO, HUMAN, ID, OTHER, REPO, log_lines, make_config, outcome
from tests.set_util import STALE, audit_lines, current_fingerprint, do_set, row, seed

CANARY = "REASON-CANARY-5517"


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


def collector(tmp_path: Path, name: str = "out") -> tuple[str, Path]:
    """A hook command that stores its stdin under a unique file, and that directory."""
    directory = tmp_path / name
    directory.mkdir(exist_ok=True)
    return f"cat > {directory}/$$.json", directory


def seen(directory: Path) -> list[dict[str, Any]]:
    docs = [json.loads(p.read_text()) for p in sorted(directory.glob("*.json"))]
    return sorted(docs, key=lambda d: (d["object_id"], d["scope"]))


def hook(cmd: str, *, async_: bool = False, timeout: str = "10s") -> dict[str, Any]:
    return {"cmd": cmd, "timeout": timeout, "async": async_}


def config_with(tmp_path: Path, hooks: dict[str, list[dict[str, Any]]], **policies: Any) -> str:
    body = policies or {"p": {"checks": [rule()], "state": "off"}}
    return make_config(tmp_path, body, hooks=hooks)


# --- post-outcome -----------------------------------------------------------------------------


def test_post_outcome_fires_after_the_commit_with_the_golden_payload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})
    put_decision(state_dir, ID)
    code, doc, _ = outcome(capsys, config, ID, "agree", *HUMAN)
    assert code == 0 and doc["effective_outcome"] == "agree"
    [payload] = seen(out)
    schema_util.assert_valid("hooks/post-outcome", payload)
    golden_hooks.assert_golden("hook-post-outcome", payload)
    assert log_lines(state_dir) == []


def test_post_outcome_carries_the_previous_effective_outcome_and_the_miss(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})
    put_decision(state_dir, ID, scope=REPO, repo=REPO, decision="deny", reason="check_denied")
    assert outcome(capsys, config, ID, "agree", *HUMAN)[0] == 0
    assert outcome(capsys, config, ID, "disagree", *HUMAN, "--signal", "review")[0] == 0
    first, second = sorted(
        (json.loads(p.read_text()) for p in out.glob("*.json")),
        key=lambda d: d["previous_effective_outcome"],
    )
    for doc in (first, second):
        schema_util.assert_valid("hooks/post-outcome", doc)
    assert (first["previous_effective_outcome"], first["effective_outcome"]) == (
        "agree",
        "disagree",
    )
    assert (first["miss"], first["signal"], first["repo"], first["scope"]) == (
        "over_strict", "review", REPO, REPO,
    )  # fmt: skip
    assert (second["previous_effective_outcome"], second["miss"]) == ("pending", None)


def test_post_outcome_environment_and_working_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    file = tmp_path / "env.txt"
    cmd = f'echo "$GATECTL_HOOK|$GATECTL_ID|$GATECTL_OBJECT_TYPE|$(pwd)" > {file}'
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})
    put_decision(state_dir, ID)
    assert outcome(capsys, config, ID, "agree", *HUMAN)[0] == 0
    assert file.read_text() == f"post-outcome|{ID}|outcome|/\n"


def test_post_outcome_fires_for_every_outcome_and_a_hostile_reason_never_reaches_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})
    reason = tmp_path / "reason.txt"
    reason.write_text(f"{CANARY} $(touch {tmp_path}/pwned) `x` ‮\n")
    put_decision(state_dir, ID)
    for verdict in ("agree", "agree", "disagree"):
        code, _, _ = outcome(capsys, config, ID, verdict, *HUMAN, "--reason-file", str(reason))
        assert code == 0
    docs = [p.read_text() for p in out.glob("*.json")]
    assert len(docs) == 3 and not any(CANARY in d for d in docs)
    assert not (tmp_path / "pwned").exists()


def test_no_hooks_configured_starts_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = config_with(tmp_path, {})
    put_decision(state_dir, ID)
    assert outcome(capsys, config, ID, "agree", *HUMAN)[0] == 0
    assert not (state_dir / "tmp").exists() or list((state_dir / "tmp").glob("hook-*")) == []
    assert log_lines(state_dir) == []


def test_the_hook_runs_after_the_commit_and_holds_no_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    probe = tmp_path / "probe.py"
    result = tmp_path / "probe.out"
    probe.write_text(
        "import sqlite3, sys\n"
        f"con = sqlite3.connect({str(state_dir / 'state.db')!r}, timeout=0)\n"
        "con.isolation_level = None\n"
        "con.execute('BEGIN IMMEDIATE')\n"  # fails at once if any lock is still held
        "n = con.execute('SELECT COUNT(*) FROM outcomes').fetchone()[0]\n"
        "con.execute('ROLLBACK')\n"
        f"open({str(result)!r}, 'w').write(str(n))\n"
    )
    cmd = f"{sys.executable} {probe}"
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})
    put_decision(state_dir, ID)
    assert outcome(capsys, config, ID, "agree", *HUMAN)[0] == 0
    assert result.read_text() == "1"  # the outcome row was already committed


# --- failures never change the result ---------------------------------------------------------


def test_a_failing_hook_is_logged_and_changes_neither_output_nor_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-outcome": [hook("exit 7"), hook(cmd)]})
    put_decision(state_dir, ID)
    code, doc, err = outcome(capsys, config, ID, "agree", *HUMAN)
    assert (code, err) == (0, "") and doc["effective_outcome"] == "agree"
    assert len(seen(out)) == 1  # the next hook still ran
    [failed] = [e for e in log_lines(state_dir) if e["event"] == "hook_failed"]
    assert failed["hook"] == "post-outcome" and failed["decision_id"] == ID
    assert failed["data"] == {"index": 0, "reason": "exit", "exit_code": 7}
    assert "exit 7" not in json.dumps(failed)


def test_a_missing_state_dir_tmp_or_unlaunchable_hook_never_changes_the_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = config_with(tmp_path, {"post-outcome": [hook("/nonexistent/binary --x")]})
    put_decision(state_dir, ID)
    code, doc, _ = outcome(capsys, config, ID, "agree", *HUMAN)
    assert code == 0 and doc["decision_id"] == ID
    assert [
        e["data"]["exit_code"] for e in log_lines(state_dir) if e["event"] == "hook_failed"
    ] == [127]


# --- the automatic drop ----------------------------------------------------------------------


def test_the_drop_fires_post_state_change_with_cause_miss_and_the_decision_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    ocmd, oout = collector(tmp_path, "o")
    scmd, sout = collector(tmp_path, "s")
    config = config_with(
        tmp_path, {"post-outcome": [hook(ocmd)], "post-state-change": [hook(scmd)]}
    )
    star = seed(state_dir, "p", "*", "enforced")
    put_decision(state_dir, ID, state="enforced", state_rev=star.rev)
    code, doc, _ = outcome(capsys, config, ID, "disagree", *AUTO)
    assert code == 0 and doc["state_change"]["cause"] == "miss"
    [change] = seen(sout)
    schema_util.assert_valid("hooks/post-state-change", change)
    golden_hooks.assert_golden("hook-post-state-change-miss", change)
    [done] = seen(oout)
    assert done["miss"] == "unsafe" and done["actor"] == "auto:bot"


def test_a_repo_scoped_drop_names_the_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    scmd, sout = collector(tmp_path, "s")
    config = config_with(tmp_path, {"post-state-change": [hook(scmd)]})
    repo_row = seed(state_dir, "p", REPO, "enforced")
    put_decision(state_dir, ID, scope=REPO, repo=REPO, state="enforced", state_rev=repo_row.rev)
    assert outcome(capsys, config, ID, "disagree", *AUTO)[0] == 0
    [change] = seen(sout)
    schema_util.assert_valid("hooks/post-state-change", change)
    assert (change["repo"], change["scope"], change["decision_id"]) == (REPO, REPO, ID)


def test_no_state_change_hook_without_a_drop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    scmd, sout = collector(tmp_path, "s")
    config = config_with(tmp_path, {"post-state-change": [hook(scmd)]})
    star = seed(state_dir, "p", "*", "enforced")
    put_decision(state_dir, ID, state="enforced", state_rev=star.rev)
    assert outcome(capsys, config, ID, "agree", *HUMAN)[0] == 0  # no miss
    put_decision(state_dir, "gd-5k2m7q5x3a2b", state="shadow", state_rev=None)
    assert outcome(capsys, config, "gd-5k2m7q5x3a2b", "disagree", *AUTO)[0] == 0  # not enforced
    assert seen(sout) == []


def test_a_stale_drop_that_changes_no_row_fires_no_state_change(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    scmd, sout = collector(tmp_path, "s")
    config = config_with(tmp_path, {"post-state-change": [hook(scmd)]})
    star = seed(state_dir, "p", "*", "enforced")
    put_decision(state_dir, ID, state="enforced", state_rev=star.rev + 5)  # another enforcement
    code, doc, _ = outcome(capsys, config, ID, "disagree", *AUTO)
    assert code == 0 and doc["state_change"] is None
    assert seen(sout) == [] and row(state_dir, "p", "*").state == "enforced"  # type: ignore[union-attr]


# --- set ----------------------------------------------------------------------------------------


def test_set_fires_one_post_state_change_with_the_golden_payload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    code, doc, _ = do_set(capsys, config, "p", "shadow", "--actor", "human:ann")
    assert code == 0 and doc["changed"] is True
    [payload] = seen(out)
    schema_util.assert_valid("hooks/post-state-change", payload)
    golden_hooks.assert_golden("hook-post-state-change-set", payload)


def test_set_environment_names_the_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    file = tmp_path / "env.txt"
    cmd = f'echo "$GATECTL_HOOK|$GATECTL_ID|$GATECTL_OBJECT_TYPE" > {file}'
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    assert do_set(capsys, config, "p", "shadow", *HUMAN)[0] == 0
    assert file.read_text() == "post-state-change|p|policy\n"


def test_set_all_fires_one_per_changed_scope_with_each_previous_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    seed(state_dir, "p", "*", "enforced")
    seed(state_dir, "p", REPO, "shadow")  # already the target state: unchanged
    seed(state_dir, "p", OTHER, "enforced")
    code, doc, _ = do_set(capsys, config, "p", "shadow", "--all", *HUMAN)
    assert code == 0 and sorted(doc["scopes_changed"]) == sorted(["*", OTHER])
    docs = seen(out)
    for d in docs:
        schema_util.assert_valid("hooks/post-state-change", d)
    assert [(d["scope"], d["previous_state"], d["state"], d["cause"]) for d in docs] == [
        ("*", "enforced", "shadow", "set"),
        (OTHER, "enforced", "shadow", "set"),
    ]
    assert all(d["decision_id"] is None for d in docs)


def test_a_reenforcement_of_an_unchanged_state_fires_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(
        tmp_path,
        {"post-state-change": [hook(cmd)]},
        p={"checks": [rule()], "state": "off"},
    )
    seed(state_dir, "p", "*", "enforced", fingerprint_=current_fingerprint(config, "p"))
    code, doc, _ = do_set(capsys, config, "p", "enforced", *HUMAN)
    assert code == 0 and doc["changed"] is False
    assert seen(out) == []
    code, doc, _ = do_set(capsys, config, "p", "shadow", "--actor", "human:ann")
    assert doc["changed"] is True and len(seen(out)) == 1
    code, doc, _ = do_set(capsys, config, "p", "shadow", "--actor", "human:ann")
    assert doc["changed"] is False and len(seen(out)) == 1


def test_a_new_scope_row_equal_to_the_inherited_state_fires_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    seed(state_dir, "p", "*", "shadow")
    code, doc, _ = do_set(capsys, config, "p", "shadow", "--repo", REPO, *HUMAN)
    assert code == 0 and doc["scopes_changed"] == [REPO]  # a row was written and audited
    assert seen(out) == []  # but the effective state did not change
    assert row(state_dir, "p", REPO) is not None


def test_a_stale_fingerprint_reenforcement_audits_but_fires_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(
        tmp_path,
        {"post-state-change": [hook(cmd)]},
        p={"checks": [rule()], "state": "off"},
    )
    seed(state_dir, "p", "*", "enforced", fingerprint_=STALE)
    code, doc, _ = do_set(capsys, config, "p", "enforced", *HUMAN)
    assert code == 0 and doc["changed"] is True
    lines = [ln for ln in audit_lines(state_dir) if ln["action"] == "state_change"]
    assert len(lines) == 1 and lines[0]["result"]["previous_state"] == "enforced"
    assert seen(out) == []


def test_set_all_over_a_scope_with_no_state_difference_fires_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(
        tmp_path,
        {"post-state-change": [hook(cmd)]},
        p={"checks": [rule()], "state": "shadow"},
    )
    code, doc, _ = do_set(
        capsys, config, "p", "shadow", "--all", *HUMAN
    )  # no rows: initial is shadow
    assert code == 0 and doc["scopes_changed"] == ["*"]
    assert seen(out) == []


def test_set_payload_never_carries_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    reason = tmp_path / "why.txt"
    reason.write_text(CANARY)
    assert do_set(capsys, config, "p", "shadow", *HUMAN, "--reason-file", str(reason))[0] == 0
    [path] = list(out.glob("*.json"))
    assert CANARY not in path.read_text()


def test_a_set_that_is_refused_or_fails_fires_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-state-change": [hook(cmd)]})
    code = main(["set", "p", "enforced", "--config", config, "--actor", "auto:bot", "--json"])
    capsys.readouterr()
    assert code == 20 and seen(out) == []


def test_a_failing_set_hook_leaves_the_result_and_exit_code_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = config_with(tmp_path, {"post-state-change": [hook("exit 3")]})
    code, doc, err = do_set(capsys, config, "p", "shadow", *HUMAN)
    assert (code, err, doc["changed"]) == (0, "", True)
    assert [
        e["data"]["exit_code"] for e in log_lines(state_dir) if e["event"] == "hook_failed"
    ] == [3]


# --- async and mixed -------------------------------------------------------------------------


def test_an_async_hook_is_detached_and_a_sync_hook_awaited(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    from tests.hook_util import read_json_file

    sync_cmd, sync_out = collector(tmp_path, "sync")
    async_out = tmp_path / "async"
    async_out.mkdir()
    async_cmd = f"cat > {async_out}/a.json"
    config = config_with(
        tmp_path, {"post-state-change": [hook(async_cmd, async_=True), hook(sync_cmd)]}
    )
    assert do_set(capsys, config, "p", "shadow", *HUMAN)[0] == 0
    assert len(seen(sync_out)) == 1  # awaited: done when main returned
    # detached: arrives on its own (read until the file holds complete JSON: cat creates it first)
    assert read_json_file(async_out / "a.json")["hook"] == "post-state-change"


def test_hooks_are_not_run_in_the_command_when_none_are_configured_for_the_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    cmd, out = collector(tmp_path)
    config = config_with(tmp_path, {"post-outcome": [hook(cmd)]})  # not post-state-change
    assert do_set(capsys, config, "p", "shadow", *HUMAN)[0] == 0
    assert seen(out) == []
