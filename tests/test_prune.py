"""``gatectl prune``: what is deleted, what is kept, the lease, the audit line, hostile input."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from gatectl import cli, ids, prune
from gatectl import store as store_mod
from gatectl.store import Store
from tests import golden, schema_util
from tests.command_util import CANARY, isolate, rule, run
from tests.history_util import did, put_cache, put_decision, put_outcome
from tests.prune_util import (
    FP,
    FUTURE,
    MID,
    NOW,
    OLD,
    PAST,
    RECENT,
    REPO,
    audit_prunes,
    count,
    current_fp,
    fixed_clock,
    ids_in,
    policy_config,
    prune_run,
    write_config,
)
from tests.reconcile_util import dead_owner, live_owner, meta, put_meta


@pytest.fixture(autouse=True)
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    fixed_clock(monkeypatch)
    return isolate(monkeypatch, tmp_path)


@pytest.fixture
def cfg(tmp_path: Path) -> str:
    return write_config(tmp_path, policy_config(tmp_path))


ZERO = {"decisions": 0, "outcomes": 0, "cache": 0}


# --- what is deleted -------------------------------------------------------------------------


def test_the_golden_output_is_printed_byte_for_byte(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    good = current_fp(cfg)
    for n in range(5):
        put_decision(state_dir, did(n), when=OLD, fingerprint=FP)
    put_outcome(state_dir, did(0), "agree")
    put_outcome(state_dir, did(1), "disagree")
    for n in range(5, 8):
        put_decision(state_dir, did(n), when=OLD, fingerprint=good)
    put_cache(state_dir, "gone", None, expires_at=PAST)
    put_cache(state_dir, "live", None, expires_at=FUTURE)
    code, out, _ = run(
        capsys, ["prune", "--json", "--config", cfg, "--older-than", "90d", "--dry-run"]
    )
    assert code == 0
    golden.assert_output("prune", out)


def test_old_decisions_go_with_their_outcomes_and_current_ones_stay(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    good = current_fp(cfg)
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)  # old, stale: deleted
    put_decision(state_dir, did(2), when=MID, fingerprint=good)  # old, current: kept
    put_decision(state_dir, did(3), when=RECENT, fingerprint=FP)  # recent: kept
    put_decision(state_dir, did(4), when=MID, policy="gone", fingerprint=good)  # unconfigured
    put_outcome(state_dir, did(1), "agree")
    put_outcome(state_dir, did(1), "disagree")
    put_outcome(state_dir, did(2), "agree")
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0
    assert doc == {
        "dry_run": False,
        "already_running": False,
        "older_than": "1d",
        "deleted": {"decisions": 2, "outcomes": 2, "cache": 0},
        "kept_current": 1,
        "skipped_policies": [],
    }
    assert ids_in(state_dir) == {did(2), did(3)}
    assert count(state_dir, "outcomes") == 1


def test_a_repo_with_an_override_is_compared_with_its_override_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    data = policy_config(tmp_path)
    data["repos"] = {REPO: {"policies": {"p": {"input": {"ignore": ["x"]}}}}}
    path = write_config(tmp_path, data)
    glob, over = current_fp(path, "p", "*"), current_fp(path, "p", REPO)
    assert glob != over
    other = "github.com/org/plain"
    put_decision(state_dir, did(1), when=MID, scope=REPO, repo=REPO, fingerprint=over)  # kept
    put_decision(state_dir, did(2), when=MID, scope=REPO, repo=REPO, fingerprint=glob)  # deleted
    put_decision(state_dir, did(3), when=MID, scope=other, repo=other, fingerprint=glob)  # kept
    put_decision(state_dir, did(4), when=MID, scope=other, repo=other, fingerprint=over)  # deleted
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["kept_current"] == 2
    assert ids_in(state_dir) == {did(1), did(3)}


def test_a_policy_with_an_unreadable_fingerprint_is_skipped_and_listed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    script = tmp_path / "tool.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0)
    try:
        data = policy_config(
            tmp_path,
            {
                "p": {"checks": [rule()]},
                "q": {"checks": [{"name": "s", "type": "script", "argv": [str(script)]}]},
            },
        )
        path = write_config(tmp_path, data)
        put_decision(state_dir, did(1), when=MID, policy="q", fingerprint=FP)
        put_decision(state_dir, did(2), when=MID, policy="p", fingerprint=FP)
        code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    finally:
        script.chmod(0o600)
    assert code == 0
    assert doc["skipped_policies"] == ["q"]
    assert ids_in(state_dir) == {did(1)}


def test_a_policy_whose_definition_is_invalid_is_skipped_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, {"p": {"checks": "nope"}}))
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["skipped_policies"] == ["p"]
    assert ids_in(state_dir) == {did(1)}


def test_a_policy_named_unreadable_or_with_that_value_is_not_skipped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    data = policy_config(
        tmp_path,
        {
            "unreadable": {"checks": [rule()]},
            "r": {
                "checks": [
                    rule("unreadable", when=[{"path": "x", "op": "eq", "value": "unreadable"}])
                ]
            },
            "s": {"checks": [{"name": "s", "type": "script", "argv": ["/bin/true", "unreadable"]}]},
        },
    )
    path = write_config(tmp_path, data)
    for n, name in enumerate(["unreadable", "r", "s"]):
        put_decision(state_dir, did(n), when=MID, policy=name, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["skipped_policies"] == []
    assert doc["deleted"]["decisions"] == 3 and ids_in(state_dir) == set()


def test_a_configured_policy_name_outside_the_grammar_is_skipped_but_not_listed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, {"Bad Name": {"checks": [rule()]}}))
    put_decision(state_dir, did(1), when=MID, policy="Bad Name", fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["skipped_policies"] == []
    assert ids_in(state_dir) == {did(1)}


def test_a_dry_run_reports_skipped_policies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, {"p": {"checks": "nope"}}))
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d", "--dry-run")
    assert code == 0 and doc["dry_run"] is True and doc["skipped_policies"] == ["p"]
    assert doc["deleted"] == ZERO


def test_an_invalid_repo_override_skips_the_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    data = policy_config(tmp_path)  # the global definition is valid
    data["repos"] = {REPO: {"policies": {"p": {"checks": "nope"}}}}
    path = write_config(tmp_path, data)
    put_decision(state_dir, did(1), when=MID, scope=REPO, repo=REPO, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["skipped_policies"] == ["p"]
    assert ids_in(state_dir) == {did(1)}


def test_a_config_change_between_the_plan_and_the_delete_keeps_what_became_current(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path))
    config_path = Path(path)
    original_text = config_path.read_text(encoding="utf-8")
    original = current_fp(path)
    variant = policy_config(tmp_path, {"p": {"checks": [rule()], "input": {"ignore": ["x"]}}})
    put_decision(state_dir, did(1), when=MID, fingerprint=original)
    # at plan time the config is the variant, so the decision is stale ...
    config_path.write_text(json.dumps(variant), encoding="utf-8")
    real_plan = prune._plan

    def plan_then_revert(*args: object, **kwargs: object) -> prune._Plan:
        planned = real_plan(*args, **kwargs)  # type: ignore[arg-type]
        assert planned.doomed and planned.kept_current == 0
        config_path.write_text(original_text, encoding="utf-8")
        return planned

    monkeypatch.setattr(prune, "_plan", plan_then_revert)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["deleted"]["decisions"] == 0 and doc["kept_current"] == 1
    assert ids_in(state_dir) == {did(1)}


def test_a_config_that_becomes_invalid_before_the_delete_skips_the_policy(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path))
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    config_path = Path(path)
    real_plan = prune._plan

    def plan_then_break(*args: object, **kwargs: object) -> prune._Plan:
        planned = real_plan(*args, **kwargs)  # type: ignore[arg-type]
        assert planned.doomed
        config_path.write_text(
            json.dumps({"policies": {"p": {"checks": "nope"}}}), encoding="utf-8"
        )
        return planned

    monkeypatch.setattr(prune, "_plan", plan_then_break)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["skipped_policies"] == ["p"] and doc["deleted"]["decisions"] == 0
    assert ids_in(state_dir) == {did(1)}


# --- the age and the cache -------------------------------------------------------------------


def test_expired_cache_rows_go_whatever_the_age_is(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_cache(state_dir, "a", None, expires_at=PAST)
    put_cache(state_dir, "b", None, expires_at=PAST)
    put_cache(state_dir, "c", None, expires_at=FUTURE)
    put_decision(state_dir, did(1), when=OLD, fingerprint=FP)
    code, doc, _ = prune_run(capsys, cfg)  # no D, retention.older_than null
    assert code == 0
    assert doc["older_than"] is None and doc["deleted"] == {**ZERO, "cache": 2}
    assert count(state_dir, "agent_cache") == 1 and count(state_dir, "decisions") == 1
    [line] = audit_prunes(state_dir)
    schema_util.assert_valid("audit", line)
    assert line["inputs"]["older_than"] is None
    assert line["result"] == {"counts": {**ZERO, "cache": 2}, "older_than": None}
    assert line["target"] == "state.db"


def test_the_configured_retention_is_the_default_age(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, retention={"older_than": "36h"}))
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    put_decision(state_dir, did(2), when=RECENT, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path)
    assert code == 0 and doc["older_than"] == "36h" and doc["deleted"]["decisions"] == 1
    [line] = audit_prunes(state_dir)
    schema_util.assert_valid("audit", line)
    assert line["inputs"]["older_than"] == "36h"


def test_the_flag_beats_the_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, retention={"older_than": "1000d"}))
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    code, doc, _ = prune_run(capsys, path, "--older-than", "2d")
    assert code == 0 and doc["older_than"] == "2d" and doc["deleted"]["decisions"] == 1


def test_a_run_that_deletes_nothing_writes_no_audit_line(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=RECENT, fingerprint=FP)
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0 and doc["deleted"] == ZERO
    assert audit_prunes(state_dir) == []


def test_the_audit_and_log_files_are_never_pruned(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=OLD, fingerprint=FP)
    state_dir.joinpath("audit.jsonl").write_text('{"keep":1}\n', encoding="ascii")
    state_dir.joinpath("log.jsonl").write_text('{"keep":2}\n', encoding="ascii")
    prune_run(capsys, cfg, "--older-than", "1d")
    assert state_dir.joinpath("log.jsonl").read_text() == '{"keep":2}\n'
    assert state_dir.joinpath("audit.jsonl").read_text().startswith('{"keep":1}\n')


def test_show_on_a_pruned_id_exits_10(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    prune_run(capsys, cfg, "--older-than", "1d")
    code, out, err = run(capsys, ["show", did(1), "--config", cfg])
    assert code == 10 and out == "" and "not_found" in err
    assert err == "gatectl: not_found: no such decision\n"


# --- dry runs --------------------------------------------------------------------------------


def test_a_dry_run_changes_nothing_and_is_not_audited(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    put_outcome(state_dir, did(1), "agree")
    put_cache(state_dir, "a", None, expires_at=PAST)
    before = (count(state_dir, "decisions"), count(state_dir, "outcomes"))
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d", "--dry-run")
    assert code == 0 and doc["dry_run"] is True
    assert doc["deleted"] == {"decisions": 1, "outcomes": 1, "cache": 1}
    assert before == (count(state_dir, "decisions"), count(state_dir, "outcomes"))
    assert count(state_dir, "agent_cache") == 1
    assert audit_prunes(state_dir) == []
    assert meta(state_dir, "lease:prune") is None


def test_a_dry_run_with_no_database_creates_nothing(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    code, doc, _ = prune_run(capsys, cfg, "--dry-run")
    assert code == 0 and doc["deleted"] == ZERO
    assert not state_dir.joinpath("state.db").exists()


# --- the lease -------------------------------------------------------------------------------


def test_a_live_holder_means_already_running(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    put_cache(state_dir, "a", None, expires_at=PAST)
    holder = json.dumps(live_owner())
    put_meta(state_dir, "lease:prune", holder)
    for extra in ((), ("--dry-run",)):
        code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d", *extra)
        assert code == 0 and doc["already_running"] is True
        assert doc["deleted"] == ZERO and doc["kept_current"] == 0
    assert count(state_dir, "decisions") == 1 and count(state_dir, "agent_cache") == 1
    assert meta(state_dir, "lease:prune") == holder  # the live holder's row is untouched
    assert audit_prunes(state_dir) == []


def test_a_dead_holder_is_taken_over_and_the_lease_is_released(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    put_meta(state_dir, "lease:prune", json.dumps(dead_owner()))
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0 and doc["already_running"] is False and doc["deleted"]["decisions"] == 1
    assert meta(state_dir, "lease:prune") is None


def test_a_reconcile_lease_does_not_block_prune(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_meta(state_dir, "lease:reconcile", json.dumps(live_owner()))
    put_cache(state_dir, "a", None, expires_at=PAST)
    code, doc, _ = prune_run(capsys, cfg)
    assert code == 0 and doc["deleted"]["cache"] == 1


# --- batches and concurrency -----------------------------------------------------------------


def _bulk(
    state_dir: Path, n: int, *, policy: str = "gone", fingerprint: str = FP, start: int = 0
) -> None:
    s = store_mod.open_store(state_dir, create=True)
    assert s is not None
    with s, s.write():
        s.con.executemany(
            "INSERT INTO decisions(id, time, policy, scope, fingerprint, state, decision, reason,"
            " declared_json, checks_json, actor) VALUES(?, ?, ?, '*', ?, 'shadow', 'allow', 'r',"
            " '{}', '[]', 'auto:unknown')",
            [(f"gd-{i:012d}", MID, policy, fingerprint) for i in range(start, start + n)],
        )


def test_deletion_runs_in_batches_of_at_most_500_rows(
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    cfg: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bulk(state_dir, 1230)
    seen: list[tuple[str, int]] = []
    real = Store.execute

    def spy(self: Store, sql: str, args: tuple[object, ...] | list[object] = ()) -> int:
        changed = real(self, sql, args)
        if sql.startswith("DELETE"):
            seen.append((sql.split()[2], changed))
        return changed

    monkeypatch.setattr(Store, "execute", spy)
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0 and doc["deleted"]["decisions"] == 1230
    sizes = [n for table, n in seen if table == "decisions" and n]
    assert max(sizes) <= 500 and len(sizes) >= 3 and sum(sizes) == 1230
    assert count(state_dir, "decisions") == 0


def test_the_delete_statements_reach_decisions_by_primary_key_only(state_dir: Path) -> None:
    _bulk(state_dir, 5, policy="p")
    s = store_mod.open_store(state_dir, create=True)
    assert s is not None
    with s:
        for sql in prune._batch_sql(3):
            plan = " | ".join(
                str(r[3]) for r in s.con.execute("EXPLAIN QUERY PLAN " + sql, _EXPLAIN_ARGS)
            )
            assert "decisions_by_policy" not in plan and "decisions_by_time" not in plan, plan
        decisions_sql = prune._batch_sql(3)[-1]
        plan = " | ".join(
            str(r[3]) for r in s.con.execute("EXPLAIN QUERY PLAN " + decisions_sql, _EXPLAIN_ARGS)
        )
        assert "SEARCH decisions USING PRIMARY KEY" in plan, plan


_EXPLAIN_ARGS = ("gd-a", "gd-b", "gd-c", "p", "*", FP, MID)


def test_a_config_revert_between_two_groups_of_one_policy_is_seen(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path))
    config_path = Path(path)
    original_text = config_path.read_text(encoding="utf-8")
    original = current_fp(path)
    variant = policy_config(tmp_path, {"p": {"checks": [rule()], "input": {"ignore": ["x"]}}})
    config_path.write_text(json.dumps(variant), encoding="utf-8")
    other = "0" * len(original)  # sorts first, so its group is deleted first
    put_decision(state_dir, did(1), when=MID, fingerprint=other)  # always stale
    put_decision(state_dir, did(2), when=MID, fingerprint=original)  # stale until the revert
    real_batch = prune._decision_batch

    def batch_then_revert(*args: object, **kwargs: object) -> tuple[int, int]:
        done = real_batch(*args, **kwargs)  # type: ignore[arg-type]
        config_path.write_text(original_text, encoding="utf-8")
        return done

    monkeypatch.setattr(prune, "_decision_batch", batch_then_revert)
    code, doc, _ = prune_run(capsys, path, "--older-than", "1d")
    assert code == 0 and doc["deleted"]["decisions"] == 1 and doc["kept_current"] == 1
    assert ids_in(state_dir) == {did(2)}


def test_the_batch_scan_never_runs_inside_a_write_transaction(
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    cfg: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = current_fp(cfg)
    _bulk(state_dir, 1200, policy="p", fingerprint=good)  # kept: current
    _bulk(state_dir, 1230, policy="p", start=5000)  # stale: deleted
    scans: list[bool] = []
    real = Store.query

    def spy(self: Store, sql: str, args: tuple[object, ...] | list[object] = ()) -> list[tuple]:
        if sql.startswith("SELECT id, time FROM decisions"):
            scans.append(self.con.in_transaction)
        return real(self, sql, args)

    monkeypatch.setattr(Store, "query", spy)
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0 and doc["deleted"]["decisions"] == 1230 and doc["kept_current"] == 1200
    assert len(scans) == 3  # 500, 500, 230: the short read ends the group, no empty scan
    assert scans == [False, False, False]
    assert count(state_dir, "decisions") == 1200


def test_sixteen_concurrent_recorders_are_never_starved_while_prune_runs(
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    cfg: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = current_fp(cfg)
    _bulk(state_dir, 4000, policy="p", fingerprint=good)  # a large kept-current history
    _bulk(state_dir, 3000, policy="p", start=10_000)  # stale rows to delete
    reserve = 2.0  # defaults.record_reserve
    failures: list[str] = []
    stop = threading.Event()
    writes = [0] * 16
    first_write = [threading.Event() for _ in range(16)]

    def recorder(k: int) -> None:
        s = store_mod.open_store(state_dir, create=True, busy_timeout=reserve)
        assert s is not None
        try:
            while not stop.is_set():
                try:
                    with s.write():
                        s.con.execute(
                            "INSERT INTO outcomes(decision_id, time, outcome, signal, actor,"
                            " actor_kind) VALUES('gd-x', ?, 'agree', 'auto', 'auto:u', 'auto')",
                            (RECENT,),
                        )
                    writes[k] += 1
                    first_write[k].set()
                except Exception as exc:  # noqa: BLE001
                    failures.append(type(exc).__name__)
                time.sleep(0.01)
        finally:
            s.close()

    at_start: list[int] = []

    def pause(seconds: float) -> None:
        # the first pause is the first gap between batches: prune is running, and every
        # recorder must complete a write in that gap, which proves the lock is not hoarded
        if not at_start:
            at_start.extend(writes)
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline and any(writes[k] <= at_start[k] for k in range(16)):
                time.sleep(0.01)
        else:
            time.sleep(seconds)

    monkeypatch.setattr(prune, "default_env", lambda: prune.Env(now=lambda: NOW, pause=pause))
    threads = [threading.Thread(target=recorder, args=(k,)) for k in range(16)]
    for t in threads:
        t.start()
    try:
        for e in first_write:  # prune starts only after every recorder has written once
            assert e.wait(timeout=120)
        code, out, _ = run(capsys, ["prune", "--json", "--config", cfg, "--older-than", "1d"])
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=60)
    assert code == 0, out
    doc = json.loads(out)
    assert doc["deleted"]["decisions"] == 3000 and doc["kept_current"] == 4000
    assert failures == []
    assert at_start and all(writes[k] > at_start[k] for k in range(16))


# --- hostile input ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "",
        "abc",
        "-1d",
        "0",
        "0d",
        "1.5d",
        "10y",
        "1 d",
        "１d",
        "9" * 40 + "d",
        "999999999999999d",
        "999999999d",
        f"{CANARY}\x1b]0;x\x07",
        "‮1d",
        "1d\n",
        "x" * 5000,
    ],
)
def test_a_bad_age_exits_2_without_echoing_it(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str, value: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    code, out, err = run(capsys, ["prune", "--json", "--config", cfg, "--older-than", value])
    assert code == 2, (out, err)
    assert CANARY not in out + err and "\x1b" not in out + err
    assert "‮" not in out + err and len(out + err) < 600
    assert count(state_dir, "decisions") == 1  # nothing was deleted


def test_a_too_large_age_names_the_flag_in_fixed_text(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    code, out, err = run(capsys, ["prune", "--json", "--config", cfg, "--older-than", "999999999d"])
    assert code == 2, (out, err)
    assert "invalid --older-than: too large" in out + err


def test_a_very_large_but_valid_age_deletes_no_decisions(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=OLD, fingerprint=FP)
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "100000d")
    assert code == 0 and doc["deleted"]["decisions"] == 0


def test_stored_policy_names_with_odd_characters_do_not_break_the_run(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    for n, name in enumerate(["a'b", "p; DROP TABLE decisions", "\x1b[2J‮x", "é", "x" * 400, ""]):
        put_decision(state_dir, did(n), when=MID, policy=name, fingerprint=FP)
    code, doc, _ = prune_run(capsys, cfg, "--older-than", "1d")
    assert code == 0 and doc["deleted"]["decisions"] == 6


def test_an_invalid_shared_config_key_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write_config(tmp_path, policy_config(tmp_path, retention={"older_than": "nope"}))
    code, _, _ = run(capsys, ["prune", "--json", "--config", path])
    assert code == 2


@pytest.mark.parametrize("name", [f"{CANARY}\x1b]0;x\x07‮\x00\n" + "y" * 500, "a b", "é" * 100, ""])
def test_a_bad_me_name_never_reaches_the_audit_line_or_the_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(ids, "_os_user_name", lambda: "osuser")
    path = write_config(tmp_path, policy_config(tmp_path, me={"name": name}))
    put_cache(state_dir, "a", None, expires_at=PAST)
    code, out, err = run(capsys, ["prune", "--json", "--config", path])
    assert code == 0, err
    [line] = audit_prunes(state_dir)
    schema_util.assert_valid("audit", line)
    actor = line["actor"]
    assert actor.startswith("human:") and len(actor) <= len("human:") + 64
    assert all(c.isalnum() or c in "._@-:" for c in actor)
    assert "\x1b" not in out + err and "‮" not in out + err


def test_text_output_is_one_sanitized_summary(
    capsys: pytest.CaptureFixture[str], state_dir: Path, cfg: str
) -> None:
    put_decision(state_dir, did(1), when=MID, fingerprint=FP)
    code, out, _ = run(capsys, ["prune", "--config", cfg, "--older-than", "1d"])
    assert code == 0 and out.startswith("prune: deleted 1 decision(s)")
