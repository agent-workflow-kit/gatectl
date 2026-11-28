"""``gatectl reconcile`` (interface.md, ``reconcile``): recover what a crashed check can leave.

Under the ``reconcile`` maintenance lease (``maintenance.py``; a dry run only looks at it) it
frees dead slot rows, deletes expired cache rows, removes ``tmp/`` directories of dead owners
(``tmpsweep.py``) and stops and forgets orphaned ``gate-check`` sessions (``sessionsweep.py``).
Nothing of a live owner is ever touched: a live slot holder past its ``expires_at`` is only
reported.

The result is the counts of ``schemas/cli/reconcile.json``; a ``reconcile`` log event records a
run that did something or found something wrong (an all-zero run under cron writes nothing), and
each refusal is a ``warning`` event. A failing session ``list`` ends the sweep with exit 12; the
other steps are already done and reported.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from gatectl import audit, ids, maintenance, sessionsweep, slots, tmpsweep
from gatectl import store as store_mod
from gatectl.clock import format_ts
from gatectl.config import LoadedConfig, load_for_command
from gatectl.context import Context, Result
from gatectl.gateway import Gateway, SubprocessGateway
from gatectl.sanitize import sanitize
from gatectl.store import Store

MAX_OVERDUE_LISTED = 100


@dataclass(frozen=True)
class Env:
    """What a run depends on, so tests can substitute it."""

    gateway: Gateway = field(default_factory=SubprocessGateway)
    environ: Mapping[str, str] = field(default_factory=lambda: os.environ)
    limits: sessionsweep.Limits = field(default_factory=sessionsweep.Limits)
    now: Callable[[], datetime] = lambda: datetime.now(UTC)  # noqa: E731
    monotonic: Callable[[], float] = time.monotonic  # the session sweep's time budget


def default_env() -> Env:
    """The environment of a real ``reconcile`` (a seam for tests)."""
    return Env()


@dataclass
class _Report:
    slots_freed: int = 0
    sessions_stopped: int = 0
    sessions_forgotten: int = 0
    tmp_removed: int = 0
    cache_expired: int = 0
    overdue: int = 0
    overdue_holders: list[dict[str, Any]] = field(default_factory=list)
    sessions_checked: bool = False
    list_failed: bool = False
    notes: list[tmpsweep.Refusal] = field(default_factory=list)
    notes_dropped: int = 0


def handle(ctx: Context) -> Result:
    return run(ctx, default_env())


def run(ctx: Context, env: Env) -> Result:
    loaded = load_for_command("reconcile", ctx.args, ctx.config)
    dry = bool(ctx.args.dry_run)
    state_dir = audit.state_dir()
    store = store_mod.open_store(state_dir, create=not dry)
    try:
        if store is None:  # a dry run with no database: there is nothing stored to look at
            return _finish(ctx, dry, state_dir, _work(loaded, env, None, state_dir, True))
        if dry:
            if maintenance.is_held(store, "reconcile"):
                return _finish(ctx, dry, state_dir, None)
            return _finish(ctx, dry, state_dir, _work(loaded, env, store, state_dir, True))
        with maintenance.hold(store, "reconcile") as lease:
            if lease is None:
                return _finish(ctx, dry, state_dir, None)
            return _finish(ctx, dry, state_dir, _work(loaded, env, store, state_dir, False))
    finally:
        if store is not None:
            store.close()


def _work(
    loaded: LoadedConfig, env: Env, store: Store | None, state_dir: Any, dry: bool
) -> _Report:
    report = _Report()
    now = env.now()
    if store is not None:
        _slots(store, now, dry, report)
        _cache(store, now, dry, report)
    swept = tmpsweep.sweep(state_dir, dry_run=dry, now=time.time())
    report.tmp_removed = swept.removed
    report.notes.extend(swept.refusals)
    report.notes_dropped += swept.refusals_dropped
    if swept.truncated:
        report.notes.append(
            tmpsweep.Refusal("tmp_truncated", None, "more entries than one run looks at")
        )
    _sessions(loaded, env, state_dir, dry, report)
    return report


def _slots(store: Store, now: datetime, dry: bool, report: _Report) -> None:
    overdue = [s for s in slots.list_slots(store, now=now) if s.overdue]
    report.overdue = len(overdue)
    report.overdue_holders = [
        {"decision_id": s.decision_id, "pid": s.pid} for s in overdue[:MAX_OVERDUE_LISTED]
    ]
    report.slots_freed = slots.count_dead(store) if dry else slots.purge_dead(store)


def _cache(store: Store, now: datetime, dry: bool, report: _Report) -> None:
    when = format_ts(now)
    if dry:
        rows = store.query("SELECT COUNT(*) FROM agent_cache WHERE expires_at <= ?", (when,))
        report.cache_expired = int(rows[0][0])
        return
    report.cache_expired = store.transact(
        lambda: store.execute("DELETE FROM agent_cache WHERE expires_at <= ?", (when,))
    )


def _sessions(loaded: LoadedConfig, env: Env, state_dir: Any, dry: bool, report: _Report) -> None:
    session_cmd = loaded.session_cmd_resolved()
    if session_cmd is None:
        return  # a standalone install has no claude-session: nothing to sweep, nothing lost
    done = sessionsweep.sweep(
        env.gateway,
        tuple(session_cmd),
        env.environ,
        state_dir,
        dry_run=dry,
        limits=env.limits,
        monotonic=env.monotonic,
    )
    report.sessions_checked = done.checked
    report.list_failed = done.list_failed
    report.sessions_stopped = done.stopped
    report.sessions_forgotten = done.forgotten
    report.notes.extend(done.notes)
    report.notes_dropped += done.notes_dropped


def _payload(dry: bool, already: bool, report: _Report | None) -> dict[str, Any]:
    r = report if report is not None else _Report()
    return {
        "dry_run": dry,
        "already_running": already,
        "sessions_checked": r.sessions_checked,
        "slots_freed": r.slots_freed,
        "sessions_stopped": r.sessions_stopped,
        "sessions_forgotten": r.sessions_forgotten,
        "tmp_removed": r.tmp_removed,
        "cache_expired": r.cache_expired,
        "overdue": r.overdue,
        "overdue_holders": r.overdue_holders,
    }


def _finish(ctx: Context, dry: bool, state_dir: Any, report: _Report | None) -> Result:
    payload = _payload(dry, report is None, report)
    if report is not None and not dry:
        _log(state_dir, payload, report)
    text = _text(payload, report)
    failed = report is not None and report.list_failed
    return Result(
        payload=payload,
        text=text,
        exit_code=12 if failed else 0,
        stderr="gatectl: failed: the session list failed, the session sweep was skipped"
        if failed
        else None,
    )


def _text(payload: Mapping[str, Any], report: _Report | None) -> str:
    if payload["already_running"]:
        return "reconcile: another reconcile is running; nothing done"
    verb = "would " if payload["dry_run"] else ""
    lines = [
        f"reconcile{' (dry run)' if payload['dry_run'] else ''}: "
        f"{verb}free {payload['slots_freed']} slot(s), "
        f"remove {payload['tmp_removed']} tmp dir(s), "
        f"expire {payload['cache_expired']} cache row(s), "
        f"stop {payload['sessions_stopped']} and forget {payload['sessions_forgotten']} session(s)"
    ]
    if not payload["sessions_checked"]:
        lines.append("sessions: not checked")
    for holder in payload["overdue_holders"]:
        lines.append(
            f"overdue holder: pid {holder['pid']} (decision {holder['decision_id']}); "
            "kill -9 that pid to free the slot"
        )
    return sanitize("\n".join(lines), 4096)


_MAX_WARNINGS = 20


def _log(state_dir: Any, payload: Mapping[str, Any], report: _Report) -> None:
    """A log that cannot be written never changes the result."""
    try:
        for note in report.notes[:_MAX_WARNINGS]:
            data: dict[str, Any] = {"code": note.code, "reason": note.reason}
            if note.name is not None:
                data["name"] = note.name
            audit.append_log(
                audit.log_record(
                    level="warn",
                    event="warning",
                    message=f"reconcile: {note.code}",
                    decision_id=note.name if note.name and ids.is_decision_id(note.name) else None,
                    data=data,
                ),
                state_dir=state_dir,
            )
        counts = {k: v for k, v in payload.items() if k not in ("dry_run", "already_running")}
        dropped = report.notes_dropped + max(0, len(report.notes) - _MAX_WARNINGS)
        if dropped:
            counts["warnings_not_logged"] = dropped
        busy = any(
            payload[k] for k in ("slots_freed", "sessions_stopped", "sessions_forgotten")
        ) or any(payload[k] for k in ("tmp_removed", "cache_expired", "overdue"))
        if busy or report.list_failed:
            audit.append_log(
                audit.log_record(
                    level="warn" if report.list_failed else "info",
                    event="reconcile",
                    data=counts,
                ),
                state_dir=state_dir,
            )
    except Exception:  # noqa: S110
        pass
