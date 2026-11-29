"""``gatectl cron install|uninstall`` (interface.md, ``cron``): the managed crontab block.

The block sits between the exact lines ``# gatectl managed`` and ``# gatectl managed end`` (each
compared after removing trailing spaces, tabs and carriage returns) and holds, in order, an
explicit ``PATH=``, an ``XDG_STATE_HOME=`` line only when the variable is usable, the
``reconcile`` job every 15 minutes and the ``prune`` job at 03:17. awkit's installer writes the
same block, so every byte here is fixed by that contract.

* The table is read with ``crontab -l`` and written with ``crontab -`` (the new text on stdin),
  always through the gateway. Every line outside the block is carried over byte for byte (the
  text is decoded with ``surrogateescape``). Nothing is written when the result equals what is
  there, so a second ``install`` is a no-op.
* A table whose markers are not exactly one start line followed by one end line (a start without
  an end, an end without a start, a duplicate or interleaved block) is refused by both actions,
  with exit 12 and nothing written: like awkit, gatectl never repairs it.
* The only caller-controlled text in the block is ``$HOME`` and ``$XDG_STATE_HOME``. A value with
  a control or format character, a quote, a backslash, a backtick, ``$`` or ``%`` (cron's own
  line break), leading or trailing space, a ``:`` (home only: it would split ``PATH``), a
  relative path or more than ``MAX_VALUE`` characters is refused with exit 2 before anything
  is read or written; messages never contain the value. ``crontab``'s own messages are never
  echoed either.
"""

from __future__ import annotations

import os
import re
import signal
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import IO, Any

from gatectl import audit
from gatectl.config import load_for_command
from gatectl.context import Context, Result
from gatectl.errors import FailedError, GatectlError, UsageError
from gatectl.gateway import Child, ChildSpec, Gateway, Stdio, SubprocessGateway, read_capped
from gatectl.sanitize import sanitize

START = "# gatectl managed"
END = "# gatectl managed end"
RECONCILE = "*/15 * * * * gatectl reconcile --quiet"
PRUNE = "17 3 * * * gatectl prune --quiet"
CRONTAB = "crontab"

MAX_TABLE = 1024 * 1024  # a crontab larger than this is not edited
MAX_VALUE = 1024  # characters of HOME or XDG_STATE_HOME
CALL_TIMEOUT = 30.0  # seconds for one crontab call
_STDERR_CAP = 4096
_NO_CRONTAB = re.compile(r"(?:crontab: )?no crontab for \S+")  # Vixie and cronie wording
_MARKER_TRAIL = " \t\r"
_FORBIDDEN = frozenset("\"'\\`$%")


@dataclass(frozen=True)
class Env:
    """What a run depends on, so tests can substitute it."""

    gateway: Gateway = field(default_factory=SubprocessGateway)
    environ: Mapping[str, str] = field(default_factory=lambda: os.environ)
    timeout: float = CALL_TIMEOUT


def default_env() -> Env:
    """The environment of a real ``cron`` (a seam for tests)."""
    return Env()


def handle(ctx: Context) -> Result:
    return run(ctx, default_env())


def run(ctx: Context, env: Env) -> Result:
    load_for_command("cron", ctx.args, ctx.config)
    action = str(ctx.args.action)
    dry = bool(ctx.args.dry_run)
    try:
        entries = _entries(env.environ) if action == "install" else []
        table = _read(env)
        new = _install(table, entries) if action == "install" else _uninstall(table)
        changed = new != table
        if changed and not dry:
            _write(env, new)
    except GatectlError as e:
        if not dry:
            _log(action, False, failed=True)
        raise e from None
    if not dry:
        _log(action, changed)
    payload = {"action": action, "dry_run": dry, "changed": changed, "entries": entries}
    return Result(payload=payload, text=_text(action, dry, changed, entries, table))


# --- the block ---------------------------------------------------------------------------


def _usable(value: str) -> bool:
    if not value or len(value) > MAX_VALUE or not value.startswith("/"):
        return False
    if value != value.strip(" \t") or any(c in _FORBIDDEN for c in value):
        return False
    # categories C* (control, format, surrogate, private, unassigned) and Zl, Zp (line breaks)
    return all(unicodedata.category(c) not in ("Zl", "Zp") and unicodedata.category(c)[0] != "C"
               for c in value)  # fmt: skip


def _home(environ: Mapping[str, str]) -> str:
    raw = environ.get("HOME", "")
    if not _usable(raw) or ":" in raw:
        raise UsageError("the home directory cannot be written into a crontab safely")
    return raw


def _entries(environ: Mapping[str, str]) -> list[str]:
    """The lines between the markers. ``XDG_STATE_HOME`` appears only when gatectl would honour
    it (``audit.state_dir`` ignores an empty or relative value) and is then verified."""
    home = _home(environ)
    entries = [f"PATH={home}/.local/bin:/usr/local/bin:/usr/bin:/bin"]
    xdg = environ.get("XDG_STATE_HOME", "")
    if xdg and os.path.isabs(xdg):
        if not _usable(xdg):
            raise UsageError("XDG_STATE_HOME cannot be written into a crontab safely")
        entries.append(f"XDG_STATE_HOME={xdg}")
    entries += [RECONCILE, PRUNE]
    return entries


def _span(lines: list[str]) -> tuple[int, int] | None:
    """The (start, end) line indexes of the one block, or None when there is none; a table whose
    markers are not exactly one start followed by one end raises ``FailedError``."""
    found: tuple[int, int] | None = None
    start: int | None = None
    for i, line in enumerate(lines):
        bare = line.rstrip(_MARKER_TRAIL)
        if bare == START:
            if start is not None or found is not None:
                raise _malformed()
            start = i
        elif bare == END:
            if start is None:
                raise _malformed()
            found, start = (start, i), None
    if start is not None:
        raise _malformed()
    return found


def _malformed() -> FailedError:
    return FailedError(
        "the crontab has a malformed gatectl block (start without end, end without start, "
        "duplicate or interleaved markers); fix it by hand, nothing was changed"
    )


def _install(table: str, entries: list[str]) -> str:
    block = [START, *entries, END]
    lines = table.split("\n")
    span = _span(lines)
    if span is not None:
        lines[span[0] : span[1] + 1] = block
        if lines[-1] != "":  # the old end marker was the unterminated last line
            lines.append("")
        return "\n".join(lines)
    if table and not table.endswith("\n"):
        table += "\n"
    return table + "\n".join(block) + "\n"


def _uninstall(table: str) -> str:
    lines = table.split("\n")
    span = _span(lines)
    if span is None:
        return table
    del lines[span[0] : span[1] + 1]
    if lines and lines[-1] != "":  # the end marker was the unterminated last line
        lines.append("")
    return "\n".join(lines)


# --- crontab -----------------------------------------------------------------------------


def _call(
    env: Env, args: tuple[str, ...], stdin: bytes | None, timeout_message: str
) -> tuple[int, bytes, bytes, bool]:
    """Run ``crontab args``; returns (exit code, stdout, stderr, stdout truncated).

    ``stdin`` is written and closed by a thread, and both outputs are read by threads, so a full
    pipe never stalls the child. At the deadline the child's own process group is killed.
    """
    reading = stdin is None  # ``-l`` output is wanted; ``-`` output is not kept
    spec = ChildSpec(
        (CRONTAB, *args),
        stdin=Stdio.DEVNULL if stdin is None else Stdio.PIPE,
        stdout=Stdio.PIPE if reading else Stdio.DEVNULL,
        stderr=Stdio.PIPE if reading else Stdio.DEVNULL,
        own_group=True,
    )
    try:
        child = env.gateway.start(spec)
    except (OSError, ValueError):
        raise FailedError("cannot run crontab (is it installed and on PATH?)") from None
    out: dict[str, Any] = {}
    threads: list[threading.Thread] = []
    if stdin is not None and child.stdin is not None:
        threads.append(_thread(_feed, child.stdin, stdin))
    if child.stdout is not None:
        threads.append(_thread(_drain, out, "out", child.stdout, MAX_TABLE))
    if child.stderr is not None:
        threads.append(_thread(_drain, out, "err", child.stderr, _STDERR_CAP))
    deadline = time.monotonic() + env.timeout
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    try:
        if any(t.is_alive() for t in threads):
            raise TimeoutError
        code = child.wait(timeout=max(0.0, deadline - time.monotonic()))
    except TimeoutError:
        _kill(child)
        raise FailedError(timeout_message) from None
    if (child.stdout is not None and "out" not in out) or (
        child.stderr is not None and "err" not in out
    ):  # a stream that could not be read is not an empty one
        raise FailedError("cannot read crontab's output; nothing was changed")
    got = out.get("out")
    return code, got.data if got else b"", out["err"].data if "err" in out else b"", bool(
        got and got.truncated
    )  # fmt: skip


def _thread(target: Callable[..., None], *args: Any) -> threading.Thread:
    t = threading.Thread(target=target, args=args, daemon=True)
    t.start()
    return t


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
    except OSError:  # crontab ended early; its exit code tells
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _drain(out: dict[str, Any], key: str, stream: IO[bytes], cap: int) -> None:
    try:
        out[key] = read_capped(stream, cap)
    except (OSError, ValueError):
        pass


def _kill(child: Child) -> None:
    try:
        child.signal_group(signal.SIGKILL)  # the group this module started, by its own pid
        child.wait(timeout=5)
    except (OSError, TimeoutError, ValueError):
        pass


def _read(env: Env) -> str:
    code, out, err, truncated = _call(
        env, ("-l",), None, "crontab did not finish in time; nothing was changed"
    )
    if code != 0:
        # the user has no crontab yet: exit 1 and that one message, nothing else
        if code == 1 and _NO_CRONTAB.fullmatch(err.decode("utf-8", "replace").strip()):
            return ""
        raise FailedError("crontab -l failed; nothing was changed")
    if truncated:
        raise FailedError("the crontab is too large to edit; nothing was changed")
    return out.decode("utf-8", "surrogateescape")


def _write(env: Env, text: str) -> None:
    code, _, _, _ = _call(
        env,
        ("-",),
        text.encode("utf-8", "surrogateescape"),
        "crontab did not finish in time; the old table may still be in place",
    )
    if code != 0:
        raise FailedError("crontab refused the new table; the old one may still be in place")


# --- output and log ----------------------------------------------------------------------


def _text(action: str, dry: bool, changed: bool, entries: list[str], table: str) -> str:
    """One sanitized line per output line, so the entries of a dry run keep their line breaks."""
    label = f"cron {action}{' (dry run)' if dry else ''}"
    lines: list[str]
    if action == "install":
        if not changed:
            lines = [f"{label}: the block is already current"]
        elif dry:
            lines = [f"{label}: would write the block ({len(entries)} entries)", *entries]
        else:
            lines = [f"{label}: wrote the block ({len(entries)} entries)"]
    elif not changed:
        lines = [f"{label}: no block to remove"]
    else:
        lines = [f"{label}: {'would remove' if dry else 'removed'} the block"]
    return "\n".join(sanitize(line, 4096) for line in lines)


def _log(action: str, changed: bool, failed: bool = False) -> None:
    """One ``cron`` log event per real run; a failing log never changes the outcome."""
    data: dict[str, Any] = {"action": action, "changed": changed}
    if failed:
        data["failed"] = True
    try:
        audit.append_log(
            audit.log_record(level="warn" if failed else "info", event="cron", data=data),
            state_dir=audit.state_dir(),
        )
    except Exception:  # noqa: S110
        pass
