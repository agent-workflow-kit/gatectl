"""``post-outcome`` and ``post-state-change``: payloads, and how ``outcome`` and ``set`` fire them.

interface.md, Hooks. Both commands fire after the commit and after the result is printed, from
``Result.after_detach`` (so the state database is closed and no transaction or lock is held):

* ``async: true`` hooks of an event go to the detached supervisor (``hooks.start_detached``),
  exactly as ``check`` does for ``post-decision``;
* ``async: false`` hooks are awaited in this process (``hooks.run_hooks``), one after the other
  in config order, each within its own timeout. The total is bounded by the sum of the timeouts
  (plus the kill grace of each) of at most 64 hooks per event. SIGTERM, SIGINT and SIGHUP during
  that wait end the running hook's group with the runner's kill sequence, skip the rest and
  remove the hook's directory; the command's result and exit code are already final and stay.

Payloads are built from closed fields only (names and ids that matched their grammar when they
were stored or parsed): never a reason, an input, a label or any other free text. A hook problem
is a log event and never raises; ``fire`` never raises either.
"""

from __future__ import annotations

import os
import signal
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import FrameType
from typing import Any

from gatectl import audit, hooks
from gatectl.config_models import HookEntry
from gatectl.gateway import Gateway, SubprocessGateway

_HANDLED = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


@dataclass(frozen=True)
class Planned:
    """One event and, per command, whether it is detached (``async: true``)."""

    event: hooks.HookEvent
    detached: tuple[bool, ...]


def _commands(
    entries: Sequence[HookEntry],
) -> tuple[tuple[hooks.HookCommand, ...], tuple[bool, ...]]:
    return (
        tuple(hooks.HookCommand(h.cmd, h.timeout.total_seconds()) for h in entries),
        tuple(h.async_ for h in entries),
    )


def _repo(scope: str) -> str | None:
    return None if scope == "*" else scope


def outcome_event(
    entries: Sequence[HookEntry],
    *,
    decision_id: str,
    policy: str,
    scope: str,
    outcome: str,
    signal_name: str,
    actor: str,
    effective: str,
    previous: str,
    miss: str | None,
) -> Planned | None:
    """The ``post-outcome`` event (``schemas/hooks/post-outcome.json``); ``None`` without hooks."""
    if not entries:
        return None
    commands, detached = _commands(entries)
    payload = {
        "tool": "gatectl",
        "hook": "post-outcome",
        "object_type": "outcome",
        "object_id": decision_id,
        "repo": _repo(scope),
        "policy": policy,
        "scope": scope,
        "outcome": outcome,
        "signal": signal_name,
        "actor": actor,
        "effective_outcome": effective,
        "previous_effective_outcome": previous,
        "miss": miss,
    }
    event = hooks.HookEvent(
        hook="post-outcome",
        object_type="outcome",
        object_id=decision_id,
        payload=payload,
        commands=commands,
        policy=policy,
        scope=scope,
        decision_id=decision_id,
    )
    return Planned(event, detached)


def state_change_event(
    entries: Sequence[HookEntry],
    *,
    policy: str,
    scope: str,
    state: str,
    previous_state: str,
    cause: str,
    actor: str,
    decision_id: str | None,
) -> Planned | None:
    """The ``post-state-change`` event (``schemas/hooks/post-state-change.json``)."""
    if not entries:
        return None
    commands, detached = _commands(entries)
    payload = {
        "tool": "gatectl",
        "hook": "post-state-change",
        "object_type": "policy",
        "object_id": policy,
        "repo": _repo(scope),
        "scope": scope,
        "state": state,
        "previous_state": previous_state,
        "cause": cause,
        "actor": actor,
        "decision_id": decision_id,
    }
    event = hooks.HookEvent(
        hook="post-state-change",
        object_type="policy",
        object_id=policy,
        payload=payload,
        commands=commands,
        policy=policy,
        scope=scope,
        decision_id=decision_id,
    )
    return Planned(event, detached)


def _subset(planned: Planned, *, detached: bool) -> hooks.HookEvent | None:
    commands = tuple(
        c for c, d in zip(planned.event.commands, planned.detached, strict=True) if d == detached
    )
    return replace(planned.event, commands=commands) if commands else None


def fire(
    planned: Sequence[Planned | None],
    *,
    gateway: Gateway | None = None,
    environ: Mapping[str, str] | None = None,
    state_dir: Path | None = None,
) -> Callable[[], None] | None:
    """The ``Result.after_detach`` action for these events; ``None`` when there is nothing to run
    (no process is started)."""
    events = [p for p in planned if p is not None]
    if not events:
        return None

    def run() -> None:
        gw = gateway if gateway is not None else SubprocessGateway()
        env = environ if environ is not None else os.environ
        state = state_dir if state_dir is not None else audit.state_dir()
        for p in events:  # detached first: starting a supervisor is quick and never waits
            detached = _subset(p, detached=True)
            if detached is not None:
                hooks.start_detached(gw, detached, state_dir=state, environ=env)
        awaited = [e for e in (_subset(p, detached=False) for p in events) if e is not None]
        if awaited:
            _await(gw, awaited, state, env)

    return run


def _await(
    gw: Gateway, events: Sequence[hooks.HookEvent], state: Path, environ: Mapping[str, str]
) -> None:
    stop = [False]

    def on_signal(signum: int, frame: FrameType | None) -> None:
        stop[0] = True

    def cancel() -> bool:
        return stop[0]

    saved: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in _HANDLED:
            try:
                saved[sig] = signal.signal(sig, on_signal)
            except (OSError, ValueError):
                pass
    try:
        for ev in events:
            if stop[0]:
                break
            try:
                hooks.run_hooks(gw, ev, state_dir=state, environ=environ, cancel=cancel)
            except Exception:  # noqa: S112  (a hook problem never reaches the command)
                continue
    finally:
        for sig, previous in saved.items():
            try:
                signal.signal(sig, previous)
            except (OSError, ValueError, TypeError):
                pass
