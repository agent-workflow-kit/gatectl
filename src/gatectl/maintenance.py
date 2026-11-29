"""The maintenance lease: one ``reconcile`` and one ``prune`` at a time (interface.md).

REUSABLE: ``reconcile`` (#32) and ``prune`` (#33, ``lease:prune``) both take their lease here;
neither re-implements holder liveness or takeover.

A lease is the ``meta`` row ``lease:<command>`` holding the holder as one JSON object
``{"pid", "start", "boot_id"}`` (the same identity as a slot or a ``tmp/`` owner file).

* ``acquire`` runs in one ``BEGIN IMMEDIATE`` transaction: it reads the row, and writes the
  caller as holder when there is no row, the holder is dead (``slots.holder_alive``: pid gone,
  zombie, other start time or other boot) or the row is unreadable in any way (never trusted
  as a live holder). A live holder gives ``None`` and nothing is written (the caller reports
  ``already_running: true`` and does nothing).
* ``release`` deletes the row only while it still holds the caller's own value, so a successor
  that took over a dead holder's lease is never released by the dead one's late cleanup. It
  never raises for a store failure: a row left behind names a process that is ending and is
  taken over as dead by the next caller.
* ``hold`` wraps both for ``with``: it yields the ``Lease`` or ``None`` (already running).
* ``holder_of`` / ``is_held`` only read (they work on a read-only store), for ``--dry-run``,
  which must not write the lease.

Nothing here starts a process.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from gatectl import procinfo, slots
from gatectl.errors import InternalError
from gatectl.store import Store, cut_sql, uncut

COMMANDS = ("reconcile", "prune")
_CHARS = 600
_PID_MAX = 2**31 - 1
_START = re.compile(r"[0-9]{1,20}", re.ASCII)
_BOOT = re.compile(r"[0-9A-Za-z._-]{1,64}", re.ASCII)
# TODO(#37): where there is no /proc the placeholders below read as a dead holder (as in slots),
# so two concurrent maintenance runs are not excluded on a platform without a start time.
_UNKNOWN_START = "0"
_UNKNOWN_BOOT = "unknown"


@dataclass(frozen=True)
class Holder:
    """A well-formed lease row."""

    pid: int
    start: str
    boot_id: str

    @property
    def alive(self) -> bool:
        return slots.holder_alive(self.pid, self.start, self.boot_id)


@dataclass(frozen=True)
class Lease:
    """A lease this process holds."""

    command: str
    pid: int
    start: str
    boot_id: str

    @property
    def key(self) -> str:
        return key_of(self.command)

    @property
    def value(self) -> str:
        return _dump(self.pid, self.start, self.boot_id)


def key_of(command: str) -> str:
    if command not in COMMANDS:
        raise ValueError("only reconcile and prune have a maintenance lease")
    return f"lease:{command}"


def _dump(pid: int, start: str, boot_id: str) -> str:
    return json.dumps({"pid": pid, "start": start, "boot_id": boot_id}, separators=(", ", ": "))


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _parse(value: object) -> Holder | None:
    """The holder a stored value names, or ``None`` for anything that is not exactly that."""
    if not isinstance(value, str):
        return None
    try:
        body = json.loads(value, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or set(body) != {"pid", "start", "boot_id"}:
        return None
    pid, start, boot = body["pid"], body["start"], body["boot_id"]
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or not 0 < pid <= _PID_MAX
        or not isinstance(start, str)
        or _START.fullmatch(start) is None
        or not isinstance(boot, str)
        or _BOOT.fullmatch(boot) is None
    ):
        return None
    return Holder(pid, start, boot)


def _read(store: Store, key: str) -> tuple[bool, Holder | None]:
    """(a row exists, its holder when well formed). One bounded read, whatever the value is."""
    rows = store.query(
        f"SELECT typeof(value), {cut_sql('value', _CHARS)} FROM meta WHERE key = ?",  # noqa: S608
        (key,),
    )
    if not rows:
        return False, None
    kind, value = rows[0]
    if kind != "text":
        return True, None
    text = uncut(value, _CHARS)
    return True, _parse(text)


def holder_of(store: Store, command: str) -> Holder | None:
    """The well-formed holder recorded for ``command`` (live or not), else ``None``."""
    return _read(store, key_of(command))[1]


def is_held(store: Store, command: str) -> bool:
    """Whether a live process holds the lease. Read only."""
    holder = holder_of(store, command)
    return holder is not None and holder.alive


def acquire(store: Store, command: str) -> Lease | None:
    """Take the lease, or ``None`` when a live holder has it. Raises ``InternalError`` when the
    store fails and ``ValueError`` for a command without a lease."""
    key = key_of(command)
    pid = os.getpid()
    lease = Lease(
        command,
        pid,
        procinfo.start_time(pid) or _UNKNOWN_START,
        procinfo.boot_id() or _UNKNOWN_BOOT,
    )

    def body() -> Lease | None:
        _, holder = _read(store, key)
        if holder is not None and holder.alive:
            return None
        store.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, lease.value))
        return lease

    return store.transact(body)


def release(store: Store, lease: Lease) -> bool:
    """Delete the own row. True when a row was removed; never raises for a store failure."""
    try:
        return bool(
            store.transact(
                lambda: store.execute(
                    "DELETE FROM meta WHERE key = ? AND value = ?", (lease.key, lease.value)
                )
            )
        )
    except InternalError:
        return False


@contextmanager
def hold(store: Store, command: str) -> Iterator[Lease | None]:
    """Yield the lease (released on every way out) or ``None`` when another run holds it."""
    lease = acquire(store, command)
    try:
        yield lease
    finally:
        if lease is not None:
            release(store, lease)
