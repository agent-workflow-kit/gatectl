"""State revisions and the automatic drop, end to end through the real commands.

``check`` records ``state_rev``, ``set`` and the drop write rows, ``outcome`` compares. The unit
level of each part lives in test_store.py, test_set.py and test_outcome_drop.py.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from gatectl import outcomecmd, store
from tests import schema_util
from tests.check_util import audit_lines, decisions, do_check, log_lines, write_input
from tests.command_util import config_file, isolate, run
from tests.set_util import HUMAN, OTHER, REPO, row, rows
from tests.test_set_race import race

AUTO = ["--actor", "auto:bot"]
RULE = {
    "name": "r",
    "type": "rule",
    "when": [{"path": "ci", "op": "ne", "value": "ok"}],
    "then": "deny",
}


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


def cfg(tmp_path: Path, name: str = "a", *, then: str = "deny") -> str:
    """A config; a different ``then`` is a different definition (a different fingerprint)."""
    return config_file(tmp_path / name, {"policies": {"p": {"checks": [{**RULE, "then": then}]}}})


def allow_input(tmp_path: Path) -> str:
    return write_input(tmp_path, {"ci": "ok"})


def sset(capsys: pytest.CaptureFixture[str], config: str, *args: str) -> dict[str, Any]:
    code, out, err = run(capsys, ["set", "p", *args, "--config", config, "--json"])
    assert code == 0, err
    return json.loads(out)  # type: ignore[no-any-return]


def check(capsys: pytest.CaptureFixture[str], config: str, tmp_path: Path, *extra: str) -> str:
    _, doc, _ = do_check(capsys, config, "p", "--input", allow_input(tmp_path), *extra)
    assert doc["decision"] == "allow"
    return str(doc["decision_id"])


def disagree(
    capsys: pytest.CaptureFixture[str], config: str, decision_id: str, *who: str
) -> dict[str, Any]:
    code, out, err = run(
        capsys, ["outcome", decision_id, "disagree", "--config", config, "--json", *who]
    )
    assert code == 0, err
    return json.loads(out)  # type: ignore[no-any-return]


def policies(capsys: pytest.CaptureFixture[str], config: str, *extra: str) -> dict[str, Any]:
    code, out, err = run(capsys, ["policies", "--json", "--config", config, *extra])
    assert code == 0, err
    (found,) = [p for p in json.loads(out)["policies"] if p["name"] == "p"]
    return found  # type: ignore[no-any-return]


def all_revs(state_dir: Path) -> list[int]:
    s = store.open_store(state_dir, create=False)
    assert s is not None
    with s:
        return [r.rev for r in s.rows("p")]


# --- revisions ---------------------------------------------------------------------------------


def test_every_row_write_gets_a_new_rev_across_set_all_and_the_drop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    seen: list[int] = []

    def top() -> int:
        revs = all_revs(state_dir)
        return max(revs)

    sset(capsys, config, "shadow", "--repo", REPO)
    seen.append(top())
    sset(capsys, config, "enforced", *HUMAN)
    star = row(state_dir, "p", "*")
    assert star is not None
    seen.append(star.rev)
    decision_id = check(capsys, config, tmp_path)
    disagree(capsys, config, decision_id, *AUTO)  # the drop writes the third rev
    dropped = row(state_dir, "p", "*")
    assert dropped is not None and dropped.cause == "miss" and dropped.state == "shadow"
    seen.append(dropped.rev)
    sset(capsys, config, "off", "--all")  # one rev per rewritten row
    after_all = rows(state_dir, "p")
    assert set(after_all) == {"*", REPO}
    seen.extend(sorted(r.rev for r in after_all.values()))
    assert seen == sorted(seen) and len(set(seen)) == len(seen)
    assert min(r.rev for r in after_all.values()) > dropped.rev


def test_a_no_op_set_and_a_skipped_drop_write_no_rev(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    decision_id = check(capsys, config, tmp_path)
    before = rows(state_dir, "p")
    assert sset(capsys, config, "enforced", *HUMAN)["changed"] is False
    assert rows(state_dir, "p") == before
    sset(capsys, config, "shadow")  # the enforcement the decision saw is gone
    mid = rows(state_dir, "p")
    assert disagree(capsys, config, decision_id, *AUTO)["state_change"] is None
    assert rows(state_dir, "p") == mid


def test_check_records_the_rev_of_the_row_that_supplied_its_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    check(capsys, config, tmp_path)  # the initial state: no row, no rev
    sset(capsys, config, "enforced", *HUMAN)
    star = row(state_dir, "p", "*")
    check(capsys, config, tmp_path)  # no repo: the * row
    check(capsys, config, tmp_path, "--repo", REPO)  # inherits the * row
    sset(capsys, config, "shadow", "--repo", REPO)
    mine = row(state_dir, "p", REPO)
    check(capsys, config, tmp_path, "--repo", REPO)  # its own row now
    check(capsys, config, tmp_path, "--repo", OTHER)  # still the * row
    assert star is not None and mine is not None and mine.rev > star.rev
    revs = [d["state_rev"] for d in decisions(state_dir)]
    assert revs == [None, star.rev, star.rev, mine.rev, star.rev]


def test_a_decision_after_the_drop_records_the_drop_rev(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    first = check(capsys, config, tmp_path)
    disagree(capsys, config, first, *AUTO)
    dropped = row(state_dir, "p", "*")
    assert dropped is not None
    _, doc, _ = do_check(capsys, config, "p", "--input", allow_input(tmp_path))
    assert doc["state"] == "shadow" and doc["enforced"] is False
    assert decisions(state_dir)[-1]["state_rev"] == dropped.rev


# --- the drop, with real decisions --------------------------------------------------------------


def test_a_re_enforcement_after_the_decision_means_no_drop_and_a_logged_skip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    """The issue's ordering test with the real commands: decision under one rev, re-enforcement
    at a later one, a late disagree."""
    old = cfg(tmp_path, "old")
    new = cfg(tmp_path, "new", then="escalate")
    sset(capsys, old, "enforced", *HUMAN)
    decision_id = check(capsys, old, tmp_path)
    first = row(state_dir, "p", "*")
    assert sset(capsys, new, "enforced", *HUMAN)["changed"] is True  # an operator accepts an edit
    again = row(state_dir, "p", "*")
    assert first is not None and again is not None and again.rev > first.rev
    doc = disagree(capsys, new, decision_id, *AUTO)
    assert doc["miss"] == "unsafe" and doc["state_change"] is None
    assert row(state_dir, "p", "*") == again and again.state == "enforced"
    assert [e["event"] for e in log_lines(state_dir)] == ["drop_skipped"]
    actions = [a["action"] for a in audit_lines(state_dir)]
    assert actions.count("state_change") == 2 and actions[-1] == "outcome"


def test_a_repo_scope_drop_leaves_the_star_row_and_lists_only_in_scopes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    decision_id = check(capsys, config, tmp_path, "--repo", REPO)
    star = row(state_dir, "p", "*")
    doc = disagree(capsys, config, decision_id, *AUTO)
    assert doc["state_change"]["scope"] == REPO
    assert row(state_dir, "p", "*") == star  # untouched: same rev, same state
    mine = row(state_dir, "p", REPO)
    assert mine is not None and mine.state == "shadow" and mine.cause == "miss"
    assert mine.fingerprint == star.fingerprint  # type: ignore[union-attr]
    flat = policies(capsys, config)
    assert flat["effective_state"] == "enforced" and flat["effective_cause"] == "set"
    assert {s["scope"]: s["state"] for s in flat["scopes"]} == {"*": "enforced", REPO: "shadow"}
    scoped = policies(capsys, config, "--repo", REPO)
    assert scoped["effective_state"] == "shadow" and scoped["effective_cause"] == "miss"
    assert scoped["effective_set_at"] == mine.set_at


def test_a_star_drop_shows_cause_miss_and_its_time_in_the_flat_view(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    decision_id = check(capsys, config, tmp_path)
    disagree(capsys, config, decision_id, *AUTO)
    dropped = row(state_dir, "p", "*")
    assert dropped is not None
    flat = policies(capsys, config)
    assert flat["effective_state"] == "shadow" and flat["effective_cause"] == "miss"
    assert flat["effective_set_at"] == dropped.set_at
    inherited = policies(capsys, config, "--repo", REPO)
    assert inherited["effective_state"] == "shadow" and inherited["effective_cause"] == "miss"
    (scope,) = flat["scopes"]
    assert scope["definition_changed"] is False  # a shadow row is never compared
    (line,) = [
        a
        for a in audit_lines(state_dir)
        if a["action"] == "state_change" and a["result"]["cause"] == "miss"
    ]
    schema_util.assert_valid("audit", line)
    assert line["result"]["previous_state"] == "enforced" and line["result"]["state"] == "shadow"
    assert line["result"]["triggered_by"] == decision_id


def replay_chain(state_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """Replay the state_change lines in audit order: each line's previous_state must be the state
    its scope effectively had at that point (its own last state, else the * scope's, else the
    initial shadow), so the chain per scope has no gap and no stale claim. Returns the lines per
    scope."""
    current: dict[str, str] = {}
    by_scope: dict[str, list[dict[str, Any]]] = {}
    for line in audit_lines(state_dir):
        if line["action"] != "state_change":
            continue
        scope = line["inputs"]["scope"]
        had = current.get(scope, current.get("*", "shadow"))
        assert line["result"]["previous_state"] == had, line
        current[scope] = line["result"]["state"]
        by_scope.setdefault(scope, []).append(line)
    return by_scope


def test_a_repo_drop_and_a_star_drop_racing_end_shadow_with_one_or_two_drops(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    star = row(state_dir, "p", "*")
    assert star is not None
    repo_id = check(capsys, config, tmp_path, "--repo", REPO)
    star_id = check(capsys, config, tmp_path)

    def argv(ref: str) -> list[str]:
        return ["outcome", ref, "disagree", "--config", config, "--json", *AUTO]

    assert race([argv(repo_id), argv(star_id)]) == [0, 0]
    found = rows(state_dir, "p")
    assert found["*"].state == "shadow" and found["*"].cause == "miss"
    # The interleaving is read off the rows: a repo row exists iff the repo drop ran first (it
    # then saw the enforced * row); a star drop first strands the repo decision, whose scope then
    # inherits shadow, so its drop is skipped.
    repo_first = REPO in found
    if repo_first:
        assert found[REPO].state == "shadow" and found[REPO].cause == "miss"
        assert star.rev < found[REPO].rev < found["*"].rev
    revs = sorted(r.rev for r in found.values())
    assert len(set(revs)) == len(revs) and revs[0] > star.rev
    chain = replay_chain(state_dir)
    assert [(x["result"]["previous_state"], x["result"]["state"]) for x in chain["*"]] == [
        ("shadow", "enforced"),
        ("enforced", "shadow"),
    ]
    assert (REPO in chain) == repo_first
    if repo_first:
        assert len(chain[REPO]) == 1
        assert chain[REPO][0]["result"]["cause"] == "miss"
        assert chain[REPO][0]["result"]["triggered_by"] == repo_id
    assert chain["*"][1]["result"]["triggered_by"] == star_id
    for lines in chain.values():
        for line in lines:
            schema_util.assert_valid("audit", line)
    skips = [e for e in log_lines(state_dir) if e["event"] == "drop_skipped"]
    assert len(skips) == (0 if repo_first else 1)
    assert [e["event"] for e in log_lines(state_dir)] == [e["event"] for e in skips]
    if skips:
        assert skips[0]["decision_id"] == repo_id


def test_a_competing_set_during_the_drop_check_cannot_make_the_drop_claim_a_stale_state(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deterministic: a ``set shadow`` is started from inside the drop's check. The drop reads and
    writes under one write lock, so the set waits and then finds shadow already (a no-op); a drop
    that read in one transaction and wrote in another would let the set commit in between and then
    claim, from a stale read, to drop an enforced row."""
    config = cfg(tmp_path)
    sset(capsys, config, "enforced", *HUMAN)
    decision_id = check(capsys, config, tmp_path)
    real = outcomecmd._drop_applies
    started: list[subprocess.Popen[bytes]] = []
    problems: list[str] = []
    sentinel = tmp_path / "set-reached-the-lock"
    # A fresh process (a forked one would inherit this process's SQLite lock state). It touches the
    # sentinel at the moment it asks for the write lock, so the hook never guesses with a timer.
    child_code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from gatectl import store\n"
        "from gatectl.cli import main\n"
        "orig = store.Store._begin\n"
        "def begin(self):\n"
        "    Path(sys.argv[1]).touch()\n"
        "    orig(self)\n"
        "store.Store._begin = begin\n"
        "sys.exit(main(sys.argv[2:]))\n"
    )
    cmd = [sys.executable, "-c", child_code, str(sentinel)]
    cmd += ["set", "p", "shadow", "--config", config, *HUMAN]

    def hooked(*args: Any, **kwargs: Any) -> bool:
        applies = real(*args, **kwargs)
        child = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(child)
        deadline = time.monotonic() + 10
        while not sentinel.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not sentinel.exists():
            problems.append("the set never reached the write lock")
            return applies
        # Still inside the drop's lock: the set must stay blocked (it cannot finish) while it waits.
        settle = time.monotonic() + 0.5
        while time.monotonic() < settle:
            if child.poll() is not None:
                problems.append("the set finished while the drop held the write lock")
                break
            time.sleep(0.01)
        return applies

    monkeypatch.setattr(outcomecmd, "_drop_applies", hooked)
    try:
        assert disagree(capsys, config, decision_id, *AUTO)["state_change"] is not None
        assert not problems, problems
        ((child),) = started
        assert child.wait(timeout=60) == 0
    finally:
        for proc in started:
            if proc.poll() is None:
                proc.terminate()  # this exact child, so a failing assertion leaves nothing running
            proc.wait(timeout=30)
    found = row(state_dir, "p", "*")
    assert found is not None and found.state == "shadow"
    chain = replay_chain(state_dir)
    assert [(x["result"]["previous_state"], x["result"]["state"]) for x in chain["*"]] == [
        ("shadow", "enforced"),
        ("enforced", "shadow"),
    ]
    assert chain["*"][1]["result"]["cause"] == "miss"


# --- set enforced on a stale row -----------------------------------------------------------------


def test_set_enforced_on_a_stale_row_clears_definition_changed_for_check_and_policies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    old = cfg(tmp_path, "old")
    new = cfg(tmp_path, "new", then="escalate")
    sset(capsys, old, "enforced", *HUMAN)
    before = row(state_dir, "p", "*")
    assert before is not None
    # the definition was edited: warned, state stands
    _, doc, _ = do_check(capsys, new, "p", "--input", allow_input(tmp_path))
    assert doc["warnings"] == ["definition_changed"] and doc["state"] == "enforced"
    stale = policies(capsys, new)
    assert stale["scopes"][0]["definition_changed"] is True
    # an operator accepts the edit
    out = sset(capsys, new, "enforced", *HUMAN)
    assert out["changed"] is True and out["previous_state"] == out["state"] == "enforced"
    after = row(state_dir, "p", "*")
    assert after is not None and after.rev > before.rev and after.fingerprint != before.fingerprint
    _, doc, _ = do_check(capsys, new, "p", "--input", allow_input(tmp_path))
    assert doc["warnings"] == [] and doc["state"] == "enforced"
    assert decisions(state_dir)[-1]["state_rev"] == after.rev
    clean = policies(capsys, new)
    assert clean["scopes"][0]["definition_changed"] is False
    assert clean["scopes"][0]["fingerprint"] == after.fingerprint
    line = [a for a in audit_lines(state_dir) if a["action"] == "state_change"][-1]
    schema_util.assert_valid("audit", line)
    assert line["result"]["previous_state"] == line["result"]["state"] == "enforced"
    assert line["result"]["cause"] == "set" and line["result"]["triggered_by"] is None
    # accepting twice is a no-op
    assert sset(capsys, new, "enforced", *HUMAN)["changed"] is False
    assert row(state_dir, "p", "*") == after


def test_a_stale_repo_row_is_cleared_by_set_enforced_on_that_repo_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    old = cfg(tmp_path, "old")
    new = cfg(tmp_path, "new", then="escalate")
    sset(capsys, old, "enforced", *HUMAN)
    sset(capsys, old, "enforced", "--repo", REPO, *HUMAN)
    star = row(state_dir, "p", "*")
    sset(capsys, new, "enforced", "--repo", REPO, *HUMAN)
    assert row(state_dir, "p", "*") == star  # the star row is still stale, and untouched
    flags = {s["scope"]: s["definition_changed"] for s in policies(capsys, new)["scopes"]}
    assert flags == {"*": True, REPO: False}
