"""The view model of ``gatectl browse``: pure state and render functions, no curses, no store.

``View`` holds what is on screen (the decision list, or a scrolling body for the detail, stats and
help screens). ``press`` applies one abstract key to it and returns the action the caller must
perform (load a detail, load the stats, reload, quit) or ``None``. ``render`` turns the state into
the exact lines of a screen of a given size. Every string from the store reaches the screen only
through ``render``, which passes it through the sanitizer again (interface.md, Untrusted text),
cuts or wraps it by display width and never emits a line wider than the screen.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

from gatectl.sanitize import sanitize

LINE_CAP = 2000
MIN_HEIGHT = 4
MIN_COLS = 19  # usable columns (width - 1): a 20-column terminal draws, 19 is too small
ELLIPSIS = "…"

HELP_LINES = (
    "gatectl browse (read-only)",
    "",
    "up, k / down, j   move or scroll",
    "page up, ctrl-b / page down, space, ctrl-f   page",
    "home, g / end, G   first / last",
    "enter, right, l   open the decision (detail, like show)",
    "s   track records (like stats; uses --policy, --repo, --since); s again goes back",
    "left, h, backspace, esc   back",
    "r   reload from the store",
    "?   this help; any key leaves it",
    "q   quit",
)


@dataclass
class Row:
    decision_id: str
    line: str


@dataclass
class Frame:
    lines: list[str]
    highlight: int | None = None  # the screen row of the selected decision, if any


@dataclass
class View:
    rows: list[Row]
    truncated: bool
    header: str
    mode: str = "list"  # list | detail | stats | help
    cursor: int = 0
    top: int = 0
    body: list[str] = field(default_factory=list)
    body_top: int = 0
    status: str = ""
    detail_id: str | None = None  # the decision the detail screen shows (reload re-reads it)
    back_mode: str = "list"  # the screen help returns to
    saved_top: int = 0  # the scroll position of that screen
    cols: int = 80  # the width of the last render (the wrapping of a body depends on it)

    def open_detail(self, lines: list[str], decision_id: str | None = None) -> None:
        self.mode, self.body, self.body_top = "detail", list(lines), 0
        self.detail_id = decision_id

    def open_stats(self, lines: list[str]) -> None:
        self.mode, self.body, self.body_top = "stats", list(lines), 0

    def reload(self, rows: list[Row], truncated: bool) -> None:
        """Replace the list; the cursor stays on the same decision when it is still there."""
        keep = selected_id(self)
        self.rows, self.truncated = list(rows), truncated
        index = next((i for i, r in enumerate(rows) if r.decision_id == keep), None)
        self.cursor = index if index is not None else min(self.cursor, max(len(rows) - 1, 0))
        self.top = 0


def cells(text: str) -> int:
    """The display width of ``text`` in terminal cells."""
    return sum(_cell(ch) for ch in text)


# The width table is best-effort: unicodedata widths plus the few ranges below where glibc wcwidth
# and ncurses disagree. Other terminals or libcs may differ; a mismatch only affects wrapping and
# alignment, never safety (control characters are always replaced, the last cell is never written).
# Printable characters whose width in ncurses/libc ``wcwidth`` differs from what the Unicode
# tables give: the screen must count what the terminal counts, or wrapping drifts.
_WIDE_EXCEPTIONS = (
    (0x302E, 0x302F),  # Hangul tone marks: combining in Unicode, two cells in libc
    (0x3248, 0x324F),  # circled number on black square: ambiguous in Unicode, two cells in libc
    (0x4DC0, 0x4DFF),  # hexagram symbols: neutral in Unicode, two cells in libc
)


def _cell(ch: str) -> int:
    code = ord(ch)
    if any(lo <= code <= hi for lo, hi in _WIDE_EXCEPTIONS):
        return 2
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _safe(text: str) -> str:
    return sanitize(text, LINE_CAP)


def clip(text: str, cols: int) -> str:
    """``text`` cut to ``cols`` cells; a cut line ends with an ellipsis."""
    if cols <= 0:
        return ""
    if cells(text) <= cols:
        return text
    out, used = [], 0
    for ch in text:
        w = _cell(ch)
        if used + w > cols - 1:
            break
        out.append(ch)
        used += w
    return "".join(out) + ELLIPSIS


def wrap(text: str, cols: int) -> list[str]:
    """``text`` hard-wrapped into pieces of at most ``cols`` cells (an empty line stays one)."""
    if cols <= 0:
        return []
    pieces: list[str] = []
    current: list[str] = []
    used = 0
    for ch in text:
        w = _cell(ch)
        if used + w > cols and current:
            pieces.append("".join(current))
            current, used = [], 0
        current.append(ch)
        used += w
    pieces.append("".join(current))
    return pieces


def selected_id(view: View) -> str | None:
    if not view.rows:
        return None
    return view.rows[min(max(view.cursor, 0), len(view.rows) - 1)].decision_id


def _body_height(height: int) -> int:
    return max(1, height - 2)


def _fit_list(view: View, bh: int) -> None:
    view.cursor = min(max(view.cursor, 0), max(len(view.rows) - 1, 0))
    if view.cursor < view.top:
        view.top = view.cursor
    if view.cursor >= view.top + bh:
        view.top = view.cursor - bh + 1
    view.top = max(view.top, 0)


def _wrapped_body(view: View) -> list[str]:
    source = HELP_LINES if view.mode == "help" else view.body
    out: list[str] = []
    for line in source:
        out.extend(wrap(_safe(line), max(view.cols - 1, 1)))
    return out


def _fit_body(view: View, bh: int) -> list[str]:
    lines = _wrapped_body(view)
    view.body_top = min(max(view.body_top, 0), max(len(lines) - bh, 0))
    return lines


def press(view: View, key: str, height: int) -> str | None:
    """Apply ``key`` ("up", "down", "pgup", "pgdn", "home", "end", "enter", "back", "quit",
    "stats", "reload", "help"; anything else is ignored). Returns the action the caller performs:
    "quit", "detail", "stats" or "reload", else ``None``."""
    bh = _body_height(height)
    if key == "quit":
        return "quit"
    if view.mode == "help":
        view.mode = view.back_mode
        view.body_top = view.saved_top
        return None
    if key == "help":
        view.back_mode, view.saved_top, view.mode = view.mode, view.body_top, "help"
        view.body_top = 0
        return None
    if key == "reload":
        return "reload"
    if key == "stats":
        if view.mode == "stats":
            view.mode = "list"
            return None
        return "stats"
    if key == "back":
        if view.mode != "list":
            view.mode = "list"
        return None
    if key == "enter":
        return "detail" if view.mode == "list" and view.rows else None
    if view.mode == "list":
        _move_cursor(view, key, bh)
    else:
        _move_body(view, key, bh)
    return None


def _move_cursor(view: View, key: str, bh: int) -> None:
    last = max(len(view.rows) - 1, 0)
    page = max(1, bh - 1)
    target = {
        "up": view.cursor - 1,
        "down": view.cursor + 1,
        "pgup": view.cursor - page,
        "pgdn": view.cursor + page,
        "home": 0,
        "end": last,
    }.get(key)
    if target is not None:
        view.cursor = min(max(target, 0), last)
    _fit_list(view, bh)


def _move_body(view: View, key: str, bh: int) -> None:
    lines = _fit_body(view, bh)
    last = max(len(lines) - bh, 0)
    page = max(1, bh - 1)
    target = {
        "up": view.body_top - 1,
        "down": view.body_top + 1,
        "pgup": view.body_top - page,
        "pgdn": view.body_top + page,
        "home": 0,
        "end": last,
    }.get(key)
    if target is not None:
        view.body_top = min(max(target, 0), last)


def render(view: View, height: int, width: int) -> Frame:
    """The lines of a ``height`` x ``width`` screen. Each is at most ``width - 1`` cells (the last
    cell is never written); a screen too small for the layout shows one notice line."""
    cols = width - 1
    if height <= 0 or cols <= 0:
        return Frame([])
    view.cols = max(width, 2)
    if height < MIN_HEIGHT or cols < MIN_COLS:
        return Frame([clip("terminal too small", cols)])
    bh = _body_height(height)
    highlight: int | None = None
    if view.mode == "list":
        title, body, highlight = _list_body(view, bh)
        footer = _footer_list(view)
    else:
        lines = _fit_body(view, bh)
        body = lines[view.body_top : view.body_top + bh]
        name = {"detail": "decision", "stats": "track records", "help": "help"}[view.mode]
        title = f"{view.header} - {name}"
        footer = "up/down scroll  left back  s stats  r reload  q quit"
    body = body + [""] * (bh - len(body))
    out = [title, *body, footer + (f"  | {view.status}" if view.status else "")]
    return Frame([clip(_safe(line), cols) for line in out], highlight)


def _list_body(view: View, bh: int) -> tuple[str, list[str], int | None]:
    _fit_list(view, bh)
    title = view.header + ("  (truncated: more decisions match)" if view.truncated else "")
    if not view.rows:
        return title, ["no decisions"], None
    shown = view.rows[view.top : view.top + bh]
    marked = [("> " if view.top + i == view.cursor else "  ") + r.line for i, r in enumerate(shown)]
    return title, marked, 1 + view.cursor - view.top


def _footer_list(view: View) -> str:
    where = f"{min(view.cursor + 1, len(view.rows))}/{len(view.rows)}" if view.rows else "0/0"
    return f"{where}  q quit  enter detail  s stats  r reload  ? help"
