"""``gatectl prune`` (interface.md, ``prune``): delete old decisions and expired cache rows.

Under the ``prune`` maintenance lease (``maintenance.py``; a dry run only looks at it) it deletes
decisions older than ``D`` with their outcomes, except the current ones, and the cache rows past
their ``expires_at`` whatever ``D`` is.

* A decision is current when its fingerprint equals the effective fingerprint of its scope for a
  configured policy (the repo's override when there is one, else the global definition). A
  policy that is not configured has no current decisions. A policy whose fingerprint cannot be
  trusted (it hit the ``unreadable`` marker, or its definition is invalid) is skipped entirely
  and listed, so a transient failure never makes live records look old.
* Rows go in batches of at most ``BATCH`` per transaction, with a short pause between batches
  so a ``check`` that records is never starved of the write lock. No ``VACUUM``; the WAL is
  checkpointed with ``PASSIVE`` at the end.
* One ``prune`` audit line is appended, in its own small transaction, when a real run deleted a
  row. ``audit.jsonl`` and ``log.jsonl`` are never pruned.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

from gatectl import audit, ids, maintenance
from gatectl import fingerprint as fingerprint_mod
from gatectl import store as store_mod
from gatectl.clock import format_ts
from gatectl.config import LoadedConfig, load_for_command
from gatectl.context import Context, Result
from gatectl.errors import ConfigInvalidError, UsageError
from gatectl.sanitize import sanitize
from gatectl.scope import Scope, resolve_effective
from gatectl.store import Store

BATCH = 500
PAUSE = 0.005  # between batches: lets a waiting writer take the lock


@dataclass(frozen=True)
class Env:
    """What a run depends on, so tests can substitute it."""

    now: Callable[[], datetime] = lambda: datetime.now(UTC)  # noqa: E731
    pause: Callable[[float], None] = time.sleep


def default_env() -> Env:
    """The environment of a real ``prune`` (a seam for tests)."""
    return Env()


Group = tuple[Any, Any, Any]  # (policy, scope, fingerprint) as stored


@dataclass
class _Plan:
    doomed: list[tuple[Group, int]] = field(default_factory=list)  # group and its old rows
    kept_current: int = 0
    skipped: list[str] = field(default_factory=list)


@dataclass
class _Counts:
    decisions: int = 0
    outcomes: int = 0
    cache: int = 0

    @property
    def any(self) -> bool:
        return bool(self.decisions or self.outcomes or self.cache)


def handle(ctx: Context) -> Result:
    return run(ctx, default_env())


def run(ctx: Context, env: Env) -> Result:
    loaded = load_for_command("prune", ctx.args, ctx.config)
    dry = bool(ctx.args.dry_run)
    now = env.now()
    age = _age(ctx.args.older_than, loaded)
    cutoff = None if age is None else _cutoff(now, age)
    state_dir = audit.state_dir()
    store = store_mod.open_store(state_dir, create=not dry)
    try:
        if store is None:  # a dry run with no database: nothing is stored
            return _finish(dry, age, False, _Counts(), _Plan())
        if dry:
            if maintenance.is_held(store, "prune"):
                return _finish(dry, age, True, _Counts(), _Plan())
            plan = _plan(store, loaded, cutoff)
            return _finish(dry, age, False, _count(store, plan, cutoff, format_ts(now)), plan)
        with maintenance.hold(store, "prune") as lease:
            if lease is None:
                return _finish(dry, age, True, _Counts(), _Plan())
            plan = _plan(store, loaded, cutoff)
            reload = partial(load_for_command, "prune", ctx.args, ctx.config)
            counts = _delete(store, plan, cutoff, format_ts(now), env, reload)
            if counts.any:
                _audit(ctx, loaded, store, age, counts)
            return _finish(dry, age, False, counts, plan)
    finally:
        if store is not None:
            store.close()


# --- the age ---------------------------------------------------------------------------------

_BAD_AGE = "invalid --older-than: expected an integer above 0 with a unit (ms, s, m, h, d)"


def _age(flag: str | None, loaded: LoadedConfig) -> timedelta | None:
    if flag is None:
        return loaded.shared.retention.older_than
    try:
        age = ids.parse_duration(flag)
    except UsageError:
        raise UsageError(_BAD_AGE) from None
    if age <= timedelta(0):
        raise UsageError(_BAD_AGE)
    return age


def _cutoff(now: datetime, age: timedelta) -> str:
    try:
        return format_ts(now - age)
    except (OverflowError, ValueError):
        raise UsageError("invalid --older-than: too large") from None


def _format_age(age: timedelta | None) -> str | None:
    if age is None:
        return None
    millis = age // timedelta(milliseconds=1)
    for unit, size in (("d", 86_400_000), ("h", 3_600_000), ("m", 60_000), ("s", 1000)):
        if millis % size == 0:
            return f"{millis // size}{unit}"
    return f"{millis}ms"


# --- which decisions are current -------------------------------------------------------------


def _current(loaded: LoadedConfig, name: str, scope: str) -> str | None:
    """The current fingerprint of ``name`` for ``scope``; None when it cannot be trusted."""
    try:
        where = Scope(scope, False, ())
        effective = resolve_effective(loaded, name, where)
        defined = fingerprint_mod.definition(name, effective.policy, loaded.shared)
    except (ConfigInvalidError, UsageError):
        return None
    if fingerprint_mod.has_unreadable(defined):
        return None
    return fingerprint_mod.fingerprint_of(defined)


def _plan(store: Store, loaded: LoadedConfig, cutoff: str | None) -> _Plan:
    plan = _Plan()
    if cutoff is None:
        return plan
    rows = store.query(
        "SELECT policy, scope, fingerprint, COUNT(*) FROM decisions WHERE time < ?"
        " GROUP BY policy, scope, fingerprint",
        (cutoff,),
    )
    by_policy: dict[Any, list[tuple[Group, int]]] = {}
    for policy, scope, fp, n in rows:
        by_policy.setdefault(policy, []).append(((policy, scope, fp), int(n)))
    skipped: set[str] = set()
    for policy, groups in by_policy.items():
        if policy not in loaded.policies:  # not configured: no current decisions
            plan.doomed.extend(groups)
            continue
        current = {scope: _current(loaded, policy, scope) for scope in {g[0][1] for g in groups}}
        if any(v is None for v in current.values()):
            if isinstance(policy, str) and ids.is_policy_name(policy):
                skipped.add(policy)
            continue
        for group, n in groups:
            if current[group[1]] == group[2]:
                plan.kept_current += n
            else:
                plan.doomed.append((group, n))
    plan.skipped = sorted(skipped)
    return plan


# --- counting and deleting -------------------------------------------------------------------

_OF_GROUP = "policy = ? AND scope = ? AND fingerprint = ? AND time < ?"


def _count(store: Store, plan: _Plan, cutoff: str | None, when: str) -> _Counts:
    counts = _Counts()
    for group, n in plan.doomed:
        counts.decisions += n
        counts.outcomes += int(
            store.query(
                "SELECT COUNT(*) FROM outcomes WHERE decision_id IN"
                f" (SELECT id FROM decisions WHERE {_OF_GROUP})",  # noqa: S608
                (*group, cutoff),
            )[0][0]
        )
    counts.cache = int(
        store.query("SELECT COUNT(*) FROM agent_cache WHERE expires_at <= ?", (when,))[0][0]
    )
    return counts


def _marks(n: int) -> str:
    return ",".join("?" for _ in range(n))


class _Untrusted:
    """The current fingerprint of a (policy, scope) could not be computed just now."""


UNTRUSTED = _Untrusted()


def _fresh(reload: Callable[[], LoadedConfig], policy: Any, scope: Any) -> str | None | _Untrusted:
    """The fingerprint that is current now (config re-read): None when the policy is no longer
    configured, ``UNTRUSTED`` when it cannot be computed."""
    try:
        loaded = reload()
    except (ConfigInvalidError, UsageError):
        return UNTRUSTED
    if policy not in loaded.policies:
        return None
    current = _current(loaded, policy, scope)
    return UNTRUSTED if current is None else current


def _delete(
    store: Store,
    plan: _Plan,
    cutoff: str | None,
    when: str,
    env: Env,
    reload: Callable[[], LoadedConfig],
) -> _Counts:
    counts = _Counts()
    first = True

    def settle() -> None:
        nonlocal first
        if not first:
            env.pause(PAUSE)
        first = False

    for group, n in plan.doomed:
        assert cutoff is not None
        policy, scope, fp = group
        # The plan is older than this group's deletion: re-read the config before every group,
        # so a revert or edit since the plan never deletes what is current now.
        now_current = _fresh(reload, policy, scope)
        if isinstance(now_current, _Untrusted):
            if isinstance(policy, str) and ids.is_policy_name(policy):
                plan.skipped = sorted({*plan.skipped, policy})
            continue
        if now_current == fp:
            plan.kept_current += n
            continue
        after: tuple[str, str] = ("", "")  # keyset: resume after the last (time, id) read
        while True:
            # read outside the write lock; the write transaction only deletes by primary key
            found = store.query(_PICK, (*group, cutoff, after[0], after[0], after[1]))
            if found:
                settle()
                keys = [r[0] for r in found]
                done = store.transact(partial(_decision_batch, store, group, cutoff, keys))
                counts.decisions += done[0]
                counts.outcomes += done[1]
            if len(found) < BATCH:
                break
            after = (found[-1][1], found[-1][0])
    while True:
        settle()
        removed = store.transact(lambda: _cache_batch(store, when))
        counts.cache += removed
        if removed == 0:
            break
    try:
        store.con.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except sqlite3.Error:
        pass  # a checkpoint that cannot run now runs with the next writer
    return counts


_PICK = (
    f"SELECT id, time FROM decisions WHERE {_OF_GROUP} AND (time > ? OR (time = ? AND id > ?))"
    f" ORDER BY time, id LIMIT {BATCH}"
)


def _decision_batch(
    store: Store, group: Group, cutoff: str, keys: Sequence[Any]
) -> tuple[int, int]:
    """Delete these decisions (by primary key) and their outcomes, each only if it still
    matches the group and the cutoff."""
    outcomes_sql, decisions_sql = _batch_sql(len(keys))
    args = (*keys, *group, cutoff)
    outcomes = store.execute(outcomes_sql, args)
    decisions = store.execute(decisions_sql, args)
    return decisions, outcomes


def _batch_sql(n: int) -> tuple[str, str]:
    """The outcomes and decisions DELETE for ``n`` ids. The unary plus on every term but ``id``
    stops SQLite choosing ``decisions_by_policy`` (which walks all old rows of the policy and
    scope under the write lock): the primary key is the only access path."""
    live = f"id IN ({_marks(n)}) AND +policy = ? AND +scope = ? AND fingerprint = ? AND +time < ?"
    return (
        f"DELETE FROM outcomes WHERE decision_id IN (SELECT id FROM decisions WHERE {live})",  # noqa: S608
        f"DELETE FROM decisions WHERE {live}",  # noqa: S608
    )


def _cache_batch(store: Store, when: str) -> int:
    return store.execute(
        "DELETE FROM agent_cache WHERE key IN"
        f" (SELECT key FROM agent_cache WHERE expires_at <= ? LIMIT {BATCH})",  # noqa: S608
        (when,),
    )


# --- audit and result ------------------------------------------------------------------------


def _audit(
    ctx: Context, loaded: LoadedConfig, store: Store, age: timedelta | None, counts: _Counts
) -> None:
    resolved = ids.resolve_actor(
        ctx.actor, stdin_tty=ctx.stdin_tty, name=ids.default_actor_name(loaded.shared.me.name)
    )
    shown = _format_age(age) if counts.decisions else None
    record = audit.audit_record(
        action="prune",
        target="state.db",
        decision_id=ctx.decision_ids,
        actor=str(resolved.actor),
        stdin_tty=ctx.stdin_tty,
        actor_source=resolved.source,
        caller_decision_ids=ctx.decision_ids,
        inputs={"older_than": shown},
        result={
            "counts": {
                "decisions": counts.decisions,
                "outcomes": counts.outcomes,
                "cache": counts.cache,
            },
            "older_than": shown,
        },
    )
    store.transact(lambda: store.append_audit(record))


def _finish(
    dry: bool, age: timedelta | None, already: bool, counts: _Counts, plan: _Plan
) -> Result:
    payload: dict[str, Any] = {
        "dry_run": dry,
        "already_running": already,
        "older_than": _format_age(age),
        "deleted": {
            "decisions": counts.decisions,
            "outcomes": counts.outcomes,
            "cache": counts.cache,
        },
        "kept_current": plan.kept_current,
        "skipped_policies": plan.skipped,
    }
    if already:
        text = "prune: another prune is running; nothing done"
    else:
        verb = "would delete" if dry else "deleted"
        text = (
            f"prune{' (dry run)' if dry else ''}: {verb} {counts.decisions} decision(s), "
            f"{counts.outcomes} outcome(s), {counts.cache} cache row(s); "
            f"kept {plan.kept_current} current"
        )
        if plan.skipped:
            text += f"\nskipped policies: {', '.join(plan.skipped)}"
    return Result(payload=payload, text=sanitize(text, 4096))
