"""``gatectl browse``: a read-only terminal view of decisions and track records.

interface.md, TUI. The data comes from the same functions as ``decisions``, ``show`` and ``stats``
(``history.list_decisions``, ``history.load``, ``statscmd.build_records``) with the same
filters, and is rendered with the same line functions, so the three commands and the screen
cannot disagree.
Every read opens ``state.db`` read-only (``open_store(create=False)``) and closes it again: it never
creates, migrates or writes ``state.db``, ``audit.jsonl`` or ``log.jsonl``, and nothing is held
open while the user reads. (SQLite may create or touch the ``-wal`` and ``-shm`` sidecars of an
existing database, and the store's vetting may tighten the mode of the state directory.)

The screen logic lives in ``browseview`` (pure functions); this module loads data (``Source``),
maps keys, and runs the curses loop. The terminal is restored on every exit path
(``curses.wrapper``). SIGTERM, SIGINT and SIGHUP set a flag (``signals.Trap``) that the loop polls
every ``POLL_MS`` milliseconds; it then raises ``Terminated`` after the terminal is restored, so
the exit code is 128 plus the signal number.
"""

from __future__ import annotations

import argparse
import contextlib
import select
import sys
from dataclasses import dataclass
from typing import Any

from gatectl import browseview, history, ids, signals, statscmd
from gatectl import store as store_mod
from gatectl.browseview import Row, View
from gatectl.config import LoadedConfig, load_for_command
from gatectl.context import Context, Result
from gatectl.decisions import decision_line, filters_of, parse_limit, require_known, show_text
from gatectl.errors import InternalError, NotFoundError, UsageError, envelope
from gatectl.sanitize import sanitize

NEED_TTY = "browse needs a terminal: stdin and stdout must both be a TTY"
NO_JSON = "browse has no JSON form"
POLL_MS = 200
_STATUS_CAP = 200


def _stdout_is_tty() -> bool:
    try:
        return sys.stdout is not None and sys.stdout.isatty()
    except (OSError, ValueError):
        return False


@dataclass
class Source:
    """What the screens show, read from the store on demand with the filters of the command line."""

    filters: history.Filters
    stats_filters: history.Filters
    limit: int
    loaded: LoadedConfig
    header: str

    @classmethod
    def open(cls, args: argparse.Namespace, config_path: str | None) -> Source:
        limit = parse_limit(args.limit)
        filters = filters_of(args)
        loaded = load_for_command("browse", args, config_path)
        # ``stats`` filters by policy, repo and since only; the same ``since`` instant is reused
        stats_filters = history.Filters(
            since=filters.since, policy=filters.policy, scope=filters.scope
        )
        shown = [
            f"{name}={value}"
            for name, value in (
                ("since", args.since),
                ("policy", args.policy),
                ("repo", args.repo),
                ("object-id", args.object_id),
                ("outcome", args.outcome),
                ("decision", args.decision),
                ("declared", args.declared),
            )
            if value is not None
        ]
        header = " ".join(["gatectl browse", *shown])
        return cls(filters, stats_filters, limit, loaded, header)

    def rows(self) -> tuple[list[Row], bool]:
        """The list of ``decisions`` for the filters: one row per decision, and ``truncated``."""
        found: list[dict[str, Any]] = []
        truncated = False
        store = store_mod.open_store(create=False)
        if store is None:
            require_known(self.loaded, None, self.filters.policy)
        else:
            with store:
                require_known(self.loaded, store, self.filters.policy)
                found, truncated = history.list_decisions(
                    store, self.filters, self.limit, set(self.loaded.policies)
                )
        return [Row(d["decision_id"], decision_line(d)) for d in found], truncated

    def detail(self, decision_id: str) -> list[str]:
        """The text of ``show`` for one decision, as lines."""
        ref = ids.parse_decision_ref(decision_id)
        store = store_mod.open_store(create=False)
        if store is None:
            raise NotFoundError("no such decision")
        with store, store.snapshot():
            document = history.load(store, history.resolve(store, ref), set(self.loaded.policies))
        return show_text(document).split("\n")

    def stats(self) -> list[str]:
        """The text of ``stats`` for the filters (policy, repo, since), as lines."""
        records: list[dict[str, Any]] = []
        store = store_mod.open_store(create=False)
        if store is None:
            require_known(self.loaded, None, self.stats_filters.policy)
        else:
            with store:
                require_known(self.loaded, store, self.stats_filters.policy)
                records = statscmd.build_records(store, self.loaded, self.stats_filters)
        return statscmd.render_text(records).split("\n")


def key_of(ch: int) -> str | None:
    """The abstract key (``browseview.press``) of a curses key code, or ``None``."""
    import curses

    named = {
        curses.KEY_DOWN: "down",
        curses.KEY_UP: "up",
        curses.KEY_NPAGE: "pgdn",
        curses.KEY_PPAGE: "pgup",
        curses.KEY_HOME: "home",
        curses.KEY_END: "end",
        curses.KEY_ENTER: "enter",
        curses.KEY_RIGHT: "enter",
        curses.KEY_LEFT: "back",
        curses.KEY_BACKSPACE: "back",
    }
    if ch in named:
        return named[ch]
    chars = {
        "j": "down",
        "k": "up",
        " ": "pgdn",
        "\x06": "pgdn",
        "\x02": "pgup",
        "g": "home",
        "G": "end",
        "\n": "enter",
        "\r": "enter",
        "l": "enter",
        "h": "back",
        "\x7f": "back",
        "\x08": "back",
        "\x1b": "back",
        "s": "stats",
        "r": "reload",
        "?": "help",
        "q": "quit",
    }
    return chars.get(chr(ch)) if 0 <= ch < 0x110000 else None


def _status(exc: BaseException) -> str:
    body = envelope(exc)["error"]
    return sanitize(f"{body['code']}: {body['message']}", _STATUS_CAP)


def dispatch(view: View, source: Source, key: str, height: int) -> bool:
    """Apply one key and perform the action it asks for. False means quit. A failed load leaves
    the screen as it was and puts one sanitized line in the status."""
    view.status = ""
    action = browseview.press(view, key, height)
    if action == "quit":
        return False
    try:
        if action == "detail":
            decision_id = browseview.selected_id(view)
            if decision_id is not None:
                view.open_detail(source.detail(decision_id), decision_id)
        elif action == "stats":
            view.open_stats(source.stats())
        elif action == "reload":
            rows, truncated = source.rows()
            view.reload(rows, truncated)
            _reload_body(view, source)
            view.status = "reloaded"
    except Exception as exc:  # the envelope hides the text of anything that is not ours
        view.status = _status(exc)
    return True


def _reload_body(view: View, source: Source) -> None:
    """Re-read the open detail or stats screen (the scroll position stays)."""
    top = view.body_top
    if view.mode == "detail" and view.detail_id is not None:
        view.open_detail(source.detail(view.detail_id), view.detail_id)
    elif view.mode == "stats":
        view.open_stats(source.stats())
    else:
        return
    view.body_top = top


def _stdin_is_dead() -> bool:
    """Whether the terminal is gone: the other end closed (hang-up or error on stdin)."""
    # POLLNVAL is left out on purpose: polling a tty is unreliable on macOS, so only a reported
    # hang-up or error counts (observed on Linux). The SIGHUP/SIGTERM/SIGINT paths work everywhere.
    try:
        poller = select.poll()
        poller.register(0, select.POLLIN)
        events = poller.poll(0)
    except (AttributeError, OSError, ValueError):
        return False
    return any(flags & (select.POLLHUP | select.POLLERR) for _, flags in events)


def _draw(screen: Any, view: View) -> None:
    import curses

    height, width = screen.getmaxyx()
    frame = browseview.render(view, height, width)
    try:
        screen.erase()
        for y, line in enumerate(frame.lines):
            attr = curses.A_REVERSE if y == frame.highlight else 0
            screen.addstr(y, 0, line, attr)
        screen.refresh()
    except curses.error:  # a screen that shrank under us; the next redraw fits
        pass


def run_loop(screen: Any, view: View, source: Source, trap: signals.Trap) -> None:
    """Draw, read a key, act; return on quit. Raises ``Terminated`` after a handled signal."""
    import curses

    screen.timeout(POLL_MS)
    dirty = True
    while True:
        trap.checkpoint()
        if dirty:
            _draw(screen, view)
            dirty = False
        ch = screen.getch()
        trap.checkpoint()
        if ch == -1:
            if _stdin_is_dead():  # a closed terminal that sent no SIGHUP: leave like q
                return
            continue
        dirty = True
        if ch == curses.KEY_RESIZE:
            continue
        key = key_of(ch)
        if key is None:
            continue
        height, _ = screen.getmaxyx()
        if not dispatch(view, source, key, height):
            return


def handle(ctx: Context) -> Result:
    if ctx.json:
        raise UsageError(NO_JSON)
    if not (ctx.stdin_tty and _stdout_is_tty()):
        raise UsageError(NEED_TTY)
    source = Source.open(ctx.args, ctx.config)
    rows, truncated = source.rows()
    view = View(rows=rows, truncated=truncated, header=source.header)
    import curses
    import os

    os.environ.setdefault("ESCDELAY", "25")
    with contextlib.ExitStack() as local:
        trap = signals.install(local)
        try:
            curses.wrapper(lambda screen: run_loop(screen, view, source, trap))
        except curses.error:
            if trap.is_set():  # the terminal failed while a signal was being handled
                raise trap.terminated() from None
            if _stdin_is_dead():  # restoring a closed terminal fails: it is gone, not broken
                return Result()
            raise InternalError("cannot use the terminal") from None
    return Result()


__all__ = ["Source", "dispatch", "handle", "key_of", "run_loop"]
