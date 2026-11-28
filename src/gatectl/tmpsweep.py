"""``reconcile``'s sweep of ``tmp/`` (interface.md, ``reconcile`` and Files).

Every entry of ``<state>/tmp/`` is a directory gatectl made: ``<decision id>`` (``gd-`` and 12
base32 characters) or ``hook-<16 hex>``, with an ``owner`` file naming the process that made it.
An entry is **dead** when that process is gone (pid, start time and boot id must all match a live
process to count as alive) or, when there is no readable ``owner``, 10 minutes after the
directory was last changed. Only dead entries are removed, and only through
``tmptree.remove_tree`` (descriptor walk, links unlinked and never entered, no mount crossed,
``owner`` last, refusal on anything unexpected).

Safety rules in this module, on top of that:

* the ``tmp`` directory and each entry are opened without following a link and must belong to
  this user; an entry on another device than ``tmp`` (a mount) or of another user is refused;
* an ``owner`` is read through ``O_NOFOLLOW | O_NONBLOCK``, must be a regular file of this user
  of at most 4 KiB and exactly the three keys ``pid``, ``start`` and ``boot_id`` of the right
  types; anything else is "no readable owner" (a FIFO cannot hang the sweep);
* an unreadable (mode 000) entry is made 0700 through the same handle-based route the removal
  uses (never in a dry run), so a live owner is still recognised;
* a name that is not one of the two grammars is never touched and never echoed: it is reported
  as ``tmp_unexpected_entry`` without its name (the ``hook-slot-<n>.lock`` files are ignored);
* a refusal is returned for the caller to log; nothing here raises for a hostile tree.

``decision_status`` answers the session sweep: is there a live ``tmp/<id>/`` for this decision.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gatectl import ids, procinfo, slots, tmptree
from gatectl.sanitize import sanitize

MAX_ENTRIES = 10000  # entries looked at per run; the rest wait for the next one
MAX_REFUSALS = 50  # refusals kept per run
OWNER_MAX_BYTES = 4096
NO_OWNER_SECONDS = 600.0
_REASON_CHARS = 300
_HOOK = re.compile(r"hook-[0-9a-f]{16}", re.ASCII)
_HOOK_LOCK = re.compile(r"hook-slot-[0-9]{1,3}\.lock", re.ASCII)
_PID_MAX = 2**31 - 1
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

LIVE = "live"
DEAD = "dead"
YOUNG = "young"  # no readable owner and changed less than 10 minutes ago: left alone
GONE = "gone"
REFUSED = "refused"


@dataclass(frozen=True)
class Refusal:
    code: str  # ``tmp_refused`` or ``tmp_unexpected_entry``
    name: str | None  # only a name that passed a grammar
    reason: str  # fixed text or sanitized and capped


@dataclass
class SweepResult:
    removed: int = 0  # directories removed (dry run: that would be)
    refusals: list[Refusal] = field(default_factory=list)
    refusals_dropped: int = 0
    truncated: bool = False

    def refuse(self, code: str, name: str | None, reason: str) -> None:
        if len(self.refusals) >= MAX_REFUSALS:
            self.refusals_dropped += 1
            return
        self.refusals.append(Refusal(code, name, sanitize(reason, _REASON_CHARS)))


def _owned(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid()


def _device(info: os.stat_result) -> int:
    return info.st_dev


def _valid_name(name: str) -> bool:
    return ids.is_decision_id(name) or _HOOK.fullmatch(name) is not None


def _pid_exists(pid: int) -> bool:
    """Whether a live (not zombie) process has this pid. Where there is no ``/proc`` the answer
    cannot be given, so it is "yes": nothing is removed on a guess (TODO(#37): macOS)."""
    if not os.path.isdir("/proc/self"):
        return True
    return procinfo.proc_state(pid) not in (None, "Z", "X")


def _owner_alive(record: dict[str, Any]) -> bool:
    pid, start, boot = record["pid"], record["start"], record["boot_id"]
    # TODO(#37): with no start time (no /proc) or no boot id the identity cannot be proven, so
    # the pid alone decides (alive while it exists): never remove what might be live.
    if not isinstance(start, str) or not boot or not procinfo.boot_id():
        return _pid_exists(pid)
    return slots.holder_alive(pid, start, boot)


def _parse_owner(data: bytes) -> dict[str, Any] | None:
    try:
        body = json.loads(data.decode("ascii"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or set(body) != {"pid", "start", "boot_id"}:
        return None
    pid, start, boot = body["pid"], body["start"], body["boot_id"]
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or not 0 < pid <= _PID_MAX
        or not (start is None or (isinstance(start, str) and 1 <= len(start) <= 20))
        or not isinstance(boot, str)
        or len(boot) > 64
    ):
        return None
    return body


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _read_owner(dir_fd: int) -> dict[str, Any] | None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(tmptree.OWNER, flags, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not _owned(info) or info.st_size > OWNER_MAX_BYTES:
            return None
        data = os.read(fd, OWNER_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > OWNER_MAX_BYTES:
        return None
    return _parse_owner(data)


def _judge(tmp_fd: int, tmp_dev: int, name: str, now: float, repair: bool) -> tuple[str, str]:
    """(status, why) of one validly named entry of ``tmp``. ``why`` is fixed text for REFUSED."""
    try:
        before = os.stat(name, dir_fd=tmp_fd, follow_symlinks=False)
    except FileNotFoundError:
        return GONE, ""
    except OSError:
        return REFUSED, "cannot look at it"
    if not stat.S_ISDIR(before.st_mode):
        return REFUSED, "not a directory (links are not followed)"
    if not _owned(before):
        return REFUSED, "not owned by this user"
    if _device(before) != tmp_dev:
        return REFUSED, "on another device"
    fd: int | None
    try:
        fd = os.open(name, _DIR, dir_fd=tmp_fd)
    except PermissionError:
        fd = None
        if repair:
            try:
                fd = tmptree.open_directory(name, tmp_fd, name)
            except (tmptree.UnsafeTree, OSError):
                fd = None
    except FileNotFoundError:
        return GONE, ""
    except OSError:
        return REFUSED, "cannot open it"
    record = None
    try:
        if fd is not None:
            after = os.fstat(fd)
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                return REFUSED, "changed while opening"
            record = _read_owner(fd)
    finally:
        if fd is not None:
            os.close(fd)
    if record is not None:
        return (LIVE if _owner_alive(record) else DEAD), ""
    changed = max(before.st_mtime, before.st_ctime)
    return (DEAD if now - changed >= NO_OWNER_SECONDS else YOUNG), ""


def sweep(state_dir: Path, *, dry_run: bool, now: float | None = None) -> SweepResult:
    """Remove (or, in a dry run, count) every dead entry of ``<state_dir>/tmp``."""
    moment = time.time() if now is None else now
    result = SweepResult()
    try:
        tmp_fd = tmptree.open_existing_tmp(state_dir)
    except tmptree.UnsafeTree as e:
        result.refuse("tmp_refused", None, str(e))
        return result
    if tmp_fd is None:
        return result
    try:
        tmp_dev = os.fstat(tmp_fd).st_dev
        real_tmp = os.path.join(os.path.realpath(state_dir), "tmp")
        try:
            with os.scandir(tmp_fd) as entries:
                found = sorted(e.name for e in _take(entries, MAX_ENTRIES + 1))
        except OSError:
            result.refuse("tmp_refused", None, "cannot list the tmp directory")
            return result
        if len(found) > MAX_ENTRIES:
            result.truncated = True
            found = found[:MAX_ENTRIES]
        for name in found:
            if _HOOK_LOCK.fullmatch(name):
                continue  # the supervisors' permanent lock files
            if not _valid_name(name):
                result.refuse("tmp_unexpected_entry", None, "an entry that gatectl did not create")
                continue
            status, why = _judge(tmp_fd, tmp_dev, name, moment, repair=not dry_run)
            if status == REFUSED:
                result.refuse("tmp_refused", name, why)
            elif status == DEAD:
                _remove(tmp_fd, real_tmp, name, dry_run, result)
    finally:
        os.close(tmp_fd)
    return result


def _take(entries: Any, limit: int) -> list[Any]:
    out: list[Any] = []
    for entry in entries:
        out.append(entry)
        if len(out) >= limit:
            break
    return out


def _remove(tmp_fd: int, real_tmp: str, name: str, dry_run: bool, result: SweepResult) -> None:
    if dry_run:
        result.removed += 1
        return
    path = os.path.join(real_tmp, name)
    try:
        tmptree.remove_tree(path)
    except tmptree.UnsafeTree as e:
        result.refuse("tmp_refused", name, str(e))
        return
    try:
        os.stat(name, dir_fd=tmp_fd, follow_symlinks=False)
    except FileNotFoundError:
        result.removed += 1
    except OSError:
        pass


def decision_status(state_dir: Path, decision_id: str, *, now: float | None = None) -> str:
    """The state of ``tmp/<decision_id>/`` for the session sweep: ``live``, ``dead``, ``young``
    (no readable owner yet), ``gone`` or ``refused`` (a bad id, or an entry that is not a plain
    directory of this user's). Only ``dead`` and ``gone`` allow a session to be swept. The path
    is built only from an id that passed the grammar and its realpath must be the entry itself
    inside ``tmp`` (never a link out of it)."""
    if not isinstance(decision_id, str) or not ids.is_decision_id(decision_id):
        return REFUSED
    moment = time.time() if now is None else now
    try:
        tmp_fd = tmptree.open_existing_tmp(state_dir)
    except tmptree.UnsafeTree:
        return REFUSED
    if tmp_fd is None:
        return GONE
    try:
        real_tmp = os.path.join(os.path.realpath(state_dir), "tmp")
        entry = os.path.join(real_tmp, decision_id)
        if os.path.lexists(entry) and os.path.realpath(entry) != entry:
            return REFUSED
        status, _ = _judge(tmp_fd, os.fstat(tmp_fd).st_dev, decision_id, moment, repair=False)
        return status
    finally:
        os.close(tmp_fd)
