"""``check`` on a full disk or a read-only filesystem (issue #35, interface.md Exit codes).

Nothing here fills a disk: the audit file's ``open`` and ``write`` are replaced in the scratch
state directory, or a file in it is made unreadable.
"""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from typing import Any

import pytest

from gatectl import audit
from tests.check_util import (
    decisions,
    do_check,
    do_set,
    isolate,
    log_lines,
    write_input,
)
from tests.command_util import config_file, run

RULE = {
    "name": "r",
    "type": "rule",
    "when": [{"path": "ci", "op": "ne", "value": "ok"}],
    "then": "deny",
}


@pytest.fixture
def sdir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


def cfg(tmp_path: Path) -> str:
    return config_file(tmp_path, {"policies": {"p": {"checks": [RULE]}}})


def bad(tmp_path: Path) -> str:
    return write_input(tmp_path, {"ci": "bad"})


def short_write(monkeypatch: pytest.MonkeyPatch, keep: int) -> None:
    real = os.write

    def partial(fd: int, data: bytes) -> int:
        return real(fd, bytes(data)[:keep])

    monkeypatch.setattr(audit, "_write", partial)


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EROFS, errno.EDQUOT, errno.EIO])
@pytest.mark.parametrize("where", ["write", "open"])
def test_a_failed_audit_append_is_a_shadow_error_and_an_enforced_exit_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    sdir: Path,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
    where: str,
) -> None:
    config = cfg(tmp_path)
    do_set(capsys, config, "p", "shadow")
    real_open = audit._open

    def boom(*_: Any, **__: Any) -> Any:
        raise OSError(code, os.strerror(code))

    def broken(patch: pytest.MonkeyPatch) -> None:
        if where == "write":
            patch.setattr(audit, "_write", boom)
        else:
            patch.setattr(
                audit,
                "_open",
                lambda p, f, *a, **k: (
                    boom() if Path(p).name == "audit.jsonl" else real_open(p, f, *a, **k)
                ),
            )

    with monkeypatch.context() as patch:
        broken(patch)
        got, doc, err = do_check(capsys, config, "p", "--input", bad(tmp_path))
    assert got == 0 and "decision_id" not in doc and doc["error"]["code"] == "internal"
    assert (doc["decision"], doc["reason"]) == ("deny", "check_denied")
    assert os.strerror(code) not in json.dumps(doc) + err
    assert decisions(sdir) == []
    if where == "open":  # a full disk takes the log with it: the answer still stands
        assert "shadow_failure" in [e["event"] for e in log_lines(sdir)]
    do_set(capsys, config, "p", "enforced")
    with monkeypatch.context() as patch:
        broken(patch)
        got, doc, err = do_check(capsys, config, "p", "--input", bad(tmp_path))
    assert got == 1 and doc["error"]["code"] == "internal" and "decision_id" not in doc
    assert decisions(sdir) == []


@pytest.mark.parametrize("state", ["shadow", "enforced"])
def test_a_short_audit_write_leaves_a_parseable_file_and_is_never_truncated_back(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    sdir: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
) -> None:
    config = cfg(tmp_path)
    do_set(capsys, config, "p", state)
    path = sdir / "audit.jsonl"
    before = path.read_bytes()  # the set's own line
    with monkeypatch.context() as patch:
        short_write(patch, 40)
        got, doc, _ = do_check(capsys, config, "p", "--input", bad(tmp_path))
    assert got == (0 if state == "shadow" else 1)
    assert "decision_id" not in doc and decisions(sdir) == []
    after = path.read_bytes()
    assert after.startswith(before) and len(after) == len(before) + 40  # the stub stays
    # the next record starts on a new line, so every complete line parses and only the stub does not
    do_set(capsys, config, "p", "shadow" if state == "enforced" else "enforced")
    lines = path.read_bytes().split(b"\n")
    parsed = 0
    broken = 0
    for line in lines:
        if not line:
            continue
        try:
            json.loads(line)
            parsed += 1
        except ValueError:
            broken += 1
    assert broken == 1 and parsed >= 2


@pytest.mark.parametrize("state", ["shadow", "enforced"])
def test_an_unreadable_state_database_is_exit_1_in_both_states(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sdir: Path, state: str
) -> None:
    config = cfg(tmp_path)
    do_set(capsys, config, "p", state)
    db = sdir / "state.db"
    db.write_bytes(b"this is not a database" * 100)
    code, out, err = run(capsys, ["check", "p", "--config", config, "--input", bad(tmp_path)])
    assert code == 1 and err.startswith("gatectl: internal p")
    assert json.loads(out)["error"]["code"] == "internal"


def test_a_failed_audit_append_and_a_failed_log_write_leave_the_shadow_answer_standing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    sdir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = cfg(tmp_path)
    do_set(capsys, config, "p", "shadow")

    def boom(*_: Any, **__: Any) -> Any:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(audit, "_open", boom)  # audit.jsonl and log.jsonl both
    got, doc, err = do_check(capsys, config, "p", "--input", bad(tmp_path))
    assert got == 0 and doc["error"]["code"] == "internal" and "decision_id" not in doc
    assert (doc["decision"], doc["reason"]) == ("deny", "check_denied")
    assert "Traceback" not in err and os.strerror(errno.ENOSPC) not in json.dumps(doc) + err
    assert decisions(sdir) == []
