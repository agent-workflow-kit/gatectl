"""``browse``'s view model: pure state and render functions (no curses, no store)."""

from __future__ import annotations

import pytest

from gatectl import browseview as bv
from gatectl.sanitize import MARKER

HOSTILE = "evil\x1b[31m\x1b]0;title\x07‮⁦\x00\r\ttext end\x9b"


def rows(n: int) -> list[bv.Row]:
    return [bv.Row(f"gd-{i:012d}", f"line {i}") for i in range(n)]


def view(n: int = 5, **extra: object) -> bv.View:
    return bv.View(rows=rows(n), truncated=False, header="decisions", **extra)  # type: ignore[arg-type]


def test_a_list_view_renders_title_rows_and_footer_in_exactly_the_screen_height() -> None:
    frame = bv.render(view(3), 10, 60)
    assert len(frame.lines) == 10
    assert frame.lines[0].startswith("decisions")
    assert "line 0" in frame.lines[1] and "line 2" in frame.lines[3]
    assert "q quit" in frame.lines[-1]
    assert frame.highlight == 1


def test_the_selected_row_is_marked_and_follows_the_cursor() -> None:
    v = view(5)
    bv.press(v, "down", 10)
    bv.press(v, "down", 10)
    frame = bv.render(v, 10, 60)
    assert frame.highlight == 3
    assert frame.lines[3].startswith("> ")
    assert not frame.lines[1].startswith("> ")


def test_the_cursor_is_clamped_at_both_ends() -> None:
    v = view(3)
    bv.press(v, "up", 10)
    assert v.cursor == 0
    for _ in range(10):
        bv.press(v, "down", 10)
    assert v.cursor == 2
    bv.press(v, "home", 10)
    assert v.cursor == 0
    bv.press(v, "end", 10)
    assert v.cursor == 2


def test_scrolling_keeps_the_cursor_on_screen() -> None:
    v = view(50)
    height = 8  # body of 6 rows
    for _ in range(20):
        bv.press(v, "down", height)
        frame = bv.render(v, height, 60)
        assert frame.highlight is not None
        assert 1 <= frame.highlight <= height - 2
    bv.press(v, "end", height)
    frame = bv.render(v, height, 60)
    assert "line 49" in frame.lines[frame.highlight or 0]


def test_page_keys_move_by_a_page() -> None:
    v = view(50)
    bv.press(v, "pgdn", 12)
    assert v.cursor == 9
    bv.press(v, "pgup", 12)
    assert v.cursor == 0


def test_an_empty_list_says_so_and_keys_do_nothing_harmful() -> None:
    v = view(0)
    frame = bv.render(v, 8, 40)
    assert any("no decisions" in line for line in frame.lines)
    assert frame.highlight is None
    for key in ("down", "up", "pgdn", "pgup", "home", "end", "enter"):
        assert bv.press(v, key, 8) is None
    assert v.mode == "list"


def test_truncated_lists_say_so() -> None:
    v = bv.View(rows=rows(2), truncated=True, header="decisions")
    assert any("truncated" in line for line in bv.render(v, 8, 80).lines)


def test_keys_request_actions_from_the_caller() -> None:
    v = view(3)
    assert bv.press(v, "enter", 10) == "detail"
    assert bv.press(v, "stats", 10) == "stats"
    assert bv.press(v, "reload", 10) == "reload"
    assert bv.press(v, "quit", 10) == "quit"
    assert bv.press(v, "no-such-key", 10) is None


def test_the_selected_id_is_the_cursor_row() -> None:
    v = view(3)
    bv.press(v, "down", 10)
    assert bv.selected_id(v) == "gd-000000000001"
    assert bv.selected_id(view(0)) is None


def test_detail_view_shows_the_lines_scrolls_and_goes_back() -> None:
    v = view(3)
    v.open_detail([f"detail {i}" for i in range(30)])
    assert v.mode == "detail"
    first = bv.render(v, 8, 40)
    assert "detail 0" in first.lines[1]
    assert first.highlight is None
    bv.press(v, "down", 8)
    assert "detail 1" in bv.render(v, 8, 40).lines[1]
    bv.press(v, "end", 8)
    assert "detail 29" in bv.render(v, 8, 40).lines[-2]
    bv.press(v, "up", 8)
    bv.press(v, "home", 8)
    assert "detail 0" in bv.render(v, 8, 40).lines[1]
    assert bv.press(v, "back", 8) is None
    assert v.mode == "list"


def test_detail_does_not_request_more_detail_and_enter_is_ignored() -> None:
    v = view(3)
    v.open_detail(["a"])
    assert bv.press(v, "enter", 8) is None
    assert bv.press(v, "stats", 8) == "stats"
    assert bv.press(v, "quit", 8) == "quit"


def test_stats_view_is_a_scrolling_body_and_back_returns_to_the_list() -> None:
    v = view(3)
    bv.press(v, "down", 10)
    v.open_stats(["rec 1", "  decisions: allow 1"])
    assert v.mode == "stats"
    assert "rec 1" in bv.render(v, 10, 40).lines[1]
    assert bv.press(v, "stats", 10) is None  # the key toggles back
    assert v.mode == "list"
    assert v.cursor == 1  # the list position survives


def test_reload_keeps_the_cursor_on_the_same_decision_when_it_is_still_there() -> None:
    v = view(5)
    bv.press(v, "down", 10)
    bv.press(v, "down", 10)
    v.reload(list(reversed(rows(5))), False)  # the old row 2 is now at index 2 again: use a shift
    v.reload([bv.Row("gd-new", "new")] + rows(5), False)
    assert bv.selected_id(v) == "gd-000000000002"


def test_reload_clamps_when_the_decision_is_gone() -> None:
    v = view(5)
    v.cursor = 4
    v.reload(rows(2), False)
    assert v.cursor == 1
    v.reload([], False)
    assert v.cursor == 0


HELP_ENTRIES = [
    "up, k / down, j",
    "page up, ctrl-b / page down, space, ctrl-f",
    "home, g / end, G",
    "enter, right, l",
    "s   track records",
    "left, h, backspace, esc   back",
    "r   reload from the store",
    "?   this help; any key leaves it",
    "q   quit",
]


@pytest.mark.parametrize("entry", HELP_ENTRIES)
def test_help_lists_each_binding(entry: str) -> None:
    assert any(line.startswith(entry) for line in bv.HELP_LINES)
    v = view(3)
    assert bv.press(v, "help", 20) is None
    assert any(line.startswith(entry) for line in bv.render(v, 30, 100).lines)


def test_any_key_leaves_help_for_the_list() -> None:
    v = view(3)
    bv.press(v, "help", 20)
    assert bv.press(v, "down", 20) is None
    assert v.mode == "list"


@pytest.mark.parametrize("mode", ["detail", "stats"])
def test_help_returns_to_the_screen_that_was_open(mode: str) -> None:
    v = view(3)
    (v.open_detail if mode == "detail" else v.open_stats)([f"line {n}" for n in range(30)])
    bv.press(v, "pgdn", 8)
    top = v.body_top
    assert top > 0
    bv.press(v, "help", 8)
    assert v.mode == "help"
    assert bv.press(v, "down", 8) is None
    assert v.mode == mode and v.body_top == top


def test_q_quits_from_help() -> None:
    v = view(3)
    bv.press(v, "help", 8)
    assert bv.press(v, "quit", 8) == "quit"


@pytest.mark.parametrize(("width", "too_small"), [(19, True), (20, False), (21, False)])
def test_twenty_columns_is_the_smallest_screen_that_draws(width: int, too_small: bool) -> None:
    frame = bv.render(view(3), 10, width)
    assert ("too small" in " ".join(frame.lines)) is too_small
    assert all(bv.cells(line) <= width - 1 for line in frame.lines)


@pytest.mark.parametrize(
    ("char", "cells"),
    [
        ("\u4dc0", 2),
        ("\u4dff", 2),
        ("\u3248", 2),
        ("\u324f", 2),
        ("\u302e", 2),
        ("\u302f", 2),
        ("\u4dbf", 2),  # next to the range: wide in Unicode already
        ("\u0301", 0),  # a combining accent still has no width
        ("a", 1),
    ],
)
def test_cells_follow_the_terminal_width_table(char: str, cells: int) -> None:
    assert bv.cells(char) == cells


def test_wrapping_counts_the_libc_wide_characters() -> None:
    assert bv.wrap("\u4dc0" * 4, 4) == ["\u4dc0\u4dc0", "\u4dc0\u4dc0"]
    assert bv.clip("\u3248" * 5, 5) == "\u3248\u3248" + bv.ELLIPSIS


@pytest.mark.parametrize("field", ["row", "header", "detail", "stats", "status"])
def test_hostile_text_never_reaches_the_screen_raw(field: str) -> None:
    v = bv.View(rows=[bv.Row("gd-aaaaaaaaaaaa", HOSTILE)], truncated=False, header="h")
    if field == "header":
        v.header = HOSTILE
    if field == "status":
        v.status = HOSTILE
    if field == "detail":
        v.open_detail([HOSTILE])
    if field == "stats":
        v.open_stats([HOSTILE])
    for line in bv.render(v, 12, 80).lines:
        assert all(ch == " " or ch.isprintable() for ch in line), repr(line)
    assert MARKER in "".join(bv.render(v, 12, 80).lines)


def test_a_line_with_an_embedded_newline_cannot_start_a_second_screen_row() -> None:
    v = bv.View(rows=[bv.Row("gd-aaaaaaaaaaaa", "one\ntwo")], truncated=False, header="h")
    frame = bv.render(v, 6, 40)
    assert len(frame.lines) == 6
    assert not any("\n" in line for line in frame.lines)


def test_every_line_fits_the_width_even_for_wide_characters() -> None:
    wide = "中" * 200  # each is two cells
    v = bv.View(rows=[bv.Row("gd-aaaaaaaaaaaa", wide)], truncated=False, header=wide)
    for width in (10, 21, 40):
        frame = bv.render(v, 6, width)
        assert all(bv.cells(line) <= width - 1 for line in frame.lines)
    v.open_detail([wide])
    assert all(bv.cells(line) <= 39 for line in bv.render(v, 6, 40).lines)


def test_long_detail_lines_wrap_so_nothing_is_lost() -> None:
    v = view(1)
    v.open_detail(["x" * 100])
    frame = bv.render(v, 10, 31)
    body = [line for line in frame.lines[1:-1] if line.strip()]
    assert "".join(body) == "x" * 100


def test_long_list_lines_are_cut_with_an_ellipsis() -> None:
    v = bv.View(rows=[bv.Row("gd-aaaaaaaaaaaa", "y" * 100)], truncated=False, header="h")
    line = bv.render(v, 6, 30).lines[1]
    assert bv.cells(line) <= 29 and line.endswith("…")


@pytest.mark.parametrize("height", [0, 1, 2, 3])
@pytest.mark.parametrize("width", [0, 1, 2, 5, 19])
def test_tiny_terminals_render_without_error(height: int, width: int) -> None:
    v = view(5)
    for mode in ("list", "detail", "stats", "help"):
        if mode == "detail":
            v.open_detail(["a", "b"])
        if mode == "stats":
            v.open_stats(["a"])
        if mode == "help":
            v.mode = "help"
        frame = bv.render(v, height, width)
        assert len(frame.lines) <= max(height, 0)
        assert all(bv.cells(line) <= max(width - 1, 0) for line in frame.lines)
        bv.press(v, "down", height)
        bv.press(v, "pgdn", height)
        bv.press(v, "end", height)


def test_tiny_terminal_shows_a_notice_when_there_is_room() -> None:
    frame = bv.render(view(5), 2, 30)
    assert "too small" in " ".join(frame.lines)


def test_a_cursor_past_the_end_after_a_shrink_still_renders() -> None:
    v = view(5)
    v.cursor = 99
    v.top = 99
    frame = bv.render(v, 10, 40)
    assert frame.highlight is not None
