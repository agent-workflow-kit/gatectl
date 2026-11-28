"""The session sweep of ``reconcile`` (interface.md, ``reconcile``; Labels).

``session_cmd list --label owner=gatectl --label state=<tag> --json`` finds the sessions gatectl
started for this state directory. A listed session is swept only when ALL of these hold:

* its id is a claude-session id and its labels, as printed, include ``owner=gatectl`` and
  ``state=<tag>`` and exactly one ``decision=<id>`` whose value matches the decision id grammar
  (anything else, an ambiguous pair included, is left alone and is not even logged);
* ``tmp/<id>/`` has no live owner (``tmpsweep.decision_status`` is ``dead`` or ``gone``). The id is
  the only thing that ever reaches a path, and only after the grammar; a label is otherwise only
  compared as a string.

A run that is not final (live or pending) gets ``stop --grace 2s --actor auto:gatectl`` (the
call has a 15 s timeout: the grace, the SIGKILL and the wait for the final run) and then
``forget``; a final one only ``forget``. A ``stop`` that does not succeed leaves the session for
the next run (no ``forget`` of something that may still run). Every call goes through the
gateway with the argv builders, the environment and the bounded, strictly parsed ``list`` of
``agent.py``; nothing a session tool prints is echoed. At most ``MAX_SESSIONS`` sessions are
swept per run, counting only those whose ``forget`` succeeded (failing ones do not starve the
rest), a session id listed twice is swept once, and the whole sweep has a wall-clock budget of
``BUDGET_SECONDS`` (``session_budget`` warning when it ends the loop). A ``--dry-run`` lists and
counts, and stops and forgets nothing.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from gatectl import agent, ids, runner, tmpsweep
from gatectl.gateway import Gateway
from gatectl.tmpsweep import Refusal

MAX_SESSIONS = 100  # swept (forgotten) per run; the rest wait for the next one
BUDGET_SECONDS = 120.0  # wall clock for the whole session sweep
_LIST_CAP = 1024 * 1024
_MAX_INSPECTED = 5000  # listing entries looked at
_MAX_LABELS = 64
_MAX_LABEL_CHARS = 128
_MAX_NOTES = 20


@dataclass(frozen=True)
class Limits:
    """The call timeouts (interface.md, Bounds); a test shortens them, the argv never changes."""

    list_timeout: float = 5.0
    stop_timeout: float = 15.0
    forget_timeout: float = 5.0
    kill_grace: float = 2.0


@dataclass
class SweepResult:
    checked: bool = False  # the list was answered
    list_failed: bool = False
    stopped: int = 0  # dry run: that would be
    forgotten: int = 0
    notes: list[Refusal] = field(default_factory=list)
    notes_dropped: int = 0

    def note(self, code: str, decision_id: str | None, reason: str) -> None:
        if len(self.notes) >= _MAX_NOTES:
            self.notes_dropped += 1
            return
        self.notes.append(Refusal(code, decision_id, reason))


@dataclass(frozen=True)
class _Candidate:
    session_id: str
    decision_id: str
    final: bool


def _candidate(item: object, tag: str) -> _Candidate | None:
    """The session an entry of the listing describes, only when it is ours in every respect."""
    if not isinstance(item, dict):
        return None
    session_id = item.get("csession_id")
    labels = item.get("labels")
    if (
        not isinstance(session_id, str)
        or agent.SESSION_ID.fullmatch(session_id) is None
        or not isinstance(labels, list)
        or len(labels) > _MAX_LABELS
    ):
        return None
    texts = [x for x in labels if isinstance(x, str) and len(x) <= _MAX_LABEL_CHARS]
    if len(texts) != len(labels) or "owner=gatectl" not in texts or f"state={tag}" not in texts:
        return None
    decisions = [x[len("decision=") :] for x in texts if x.startswith("decision=")]
    if len(decisions) != 1 or not ids.is_decision_id(decisions[0]):
        return None
    # Anything but a plain ended run is not final: stopping a final one is harmless, leaving a
    # live one is not.
    final = item.get("live") is False and item.get("pending") is False
    return _Candidate(session_id, decisions[0], final)


def sweep(
    gw: Gateway,
    session_cmd: Sequence[str],
    environ: Mapping[str, str],
    state_dir: Path,
    *,
    dry_run: bool,
    limits: Limits,
    monotonic: Callable[[], float] = time.monotonic,
) -> SweepResult:
    result = SweepResult()
    env = agent.session_env(environ)

    def call(tail: Sequence[str], timeout: float, *, capture: bool) -> runner.RunResult:
        spec = runner.RunSpec(
            argv=(*session_cmd, *tail),
            env=env,
            cwd="/",
            timeout=max(timeout, 0.01),
            capture_output=capture,
            stdout_cap=_LIST_CAP if capture else 0,
            stderr_cap=0,
            kill_grace=limits.kill_grace,
        )
        done = runner.run_process(gw, spec)
        if done.leader_unkilled or done.pipes_held:
            result.note("session_call_unclean", None, "a session call left a process behind")
        return done

    def ok(done: runner.RunResult) -> bool:
        return done.status == "exited" and done.code == 0

    tag = agent.state_tag(state_dir)
    listed = call(
        ["list", "--label", "owner=gatectl", "--label", f"state={tag}", "--json"],
        limits.list_timeout,
        capture=True,
    )
    body = None if not ok(listed) or listed.stdout_truncated else agent.parse_object(listed.stdout)
    items = body.get("sessions") if body is not None else None
    if not isinstance(items, list):
        result.list_failed = True
        result.note("session_list_failed", None, "the session list failed or was unusable")
        return result
    result.checked = True

    deadline = monotonic() + BUDGET_SECONDS
    swept = 0  # sessions whose forget succeeded
    seen: set[str] = set()
    for item in items[:_MAX_INSPECTED]:
        found = _candidate(item, tag)
        if found is None or found.session_id in seen:
            continue
        seen.add(found.session_id)
        if tmpsweep.decision_status(state_dir, found.decision_id) not in (
            tmpsweep.DEAD,
            tmpsweep.GONE,
        ):
            continue  # a live (or not yet readable) owner, or something we refuse to judge
        if swept >= MAX_SESSIONS:
            break
        if monotonic() >= deadline:
            result.note("session_budget", None, "the session sweep ran out of time")
            break
        if not found.final:
            if dry_run:
                result.stopped += 1
            elif ok(
                call(
                    ["stop", found.session_id, "--grace", agent.GRACE, "--actor", agent.ACTOR],
                    limits.stop_timeout,
                    capture=False,
                )
            ):
                result.stopped += 1
            else:
                result.note("session_stop_failed", found.decision_id, "stop did not succeed")
                continue  # it may still run: never forgotten from under it
        if dry_run:
            result.forgotten += 1
            swept += 1
        elif ok(
            call(
                [
                    "forget",
                    found.session_id,
                    "--actor",
                    agent.ACTOR,
                    "--decision-id",
                    found.decision_id,
                ],
                limits.forget_timeout,
                capture=False,
            )
        ):
            result.forgotten += 1
            swept += 1
        else:
            result.note("session_forget_failed", found.decision_id, "forget did not succeed")
    return result
