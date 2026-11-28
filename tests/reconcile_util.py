"""Helpers for the ``reconcile`` tests: a state directory with rows and ``tmp/`` entries, and a
runner that returns the exit code and the parsed result."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from gatectl import procinfo
from gatectl import store as store_mod
from tests import schema_util
from tests.command_util import config_file, rule, run

NO_SESSION_CMD = ["/nonexistent/gatectl-test/claude-session"]
D1 = "gd-aaaaaaaaaaaa"
D2 = "gd-bbbbbbbbbbbb"
D3 = "gd-cccccccccccc"
D4 = "gd-dddddddddddd"
PAST = "2026-01-01T00:00:00.000000Z"
FUTURE = "2999-01-01T00:00:00.000000Z"


def base_config(session_cmd: list[str] | None = None, **top: Any) -> dict[str, Any]:
    return {
        "session_cmd": session_cmd if session_cmd is not None else NO_SESSION_CMD,
        "policies": {"p": {"checks": [rule()]}},
        **top,
    }


def reconcile(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    *args: str,
    config: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any], str]:
    """Run ``gatectl reconcile --json``; return (exit code, parsed stdout, stderr)."""
    cfg = config_file(tmp_path, config if config is not None else base_config())
    code, out, err = run(capsys, ["reconcile", "--json", "--config", cfg, *args])
    document = json.loads(out) if out.strip() else {}
    if document and "error" not in document:
        schema_util.assert_valid("cli/reconcile", document)
    return code, document, err


def open_state(state_dir: Path) -> store_mod.Store:
    s = store_mod.open_store(state_dir, create=True)
    assert s is not None
    return s


def live_identity() -> tuple[int, str, str]:
    pid = os.getpid()
    return pid, procinfo.start_time(pid) or "", procinfo.boot_id()


def add_slot(
    state_dir: Path,
    *,
    decision: str = D1,
    live: bool = False,
    expires: str = FUTURE,
    csession: str | None = None,
    pid: int | None = None,
) -> None:
    """A slot row: ``live`` names this (running) process, otherwise a reused pid (dead)."""
    my_pid, start, boot = live_identity()
    row = (pid if pid is not None else my_pid, start if live else "1", boot)
    with open_state(state_dir) as s, s.write():
        s.con.execute(
            "INSERT INTO agent_slots(holder_pid, holder_start, boot_id, decision_id, csession_id,"
            " started_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (*row, decision, csession, PAST, expires),
        )


def slot_rows(state_dir: Path) -> list[tuple[Any, ...]]:
    with open_state(state_dir) as s:
        return s.con.execute("SELECT decision_id FROM agent_slots ORDER BY rowid").fetchall()


def add_cache(state_dir: Path, key: str, expires: str) -> None:
    with open_state(state_dir) as s, s.write():
        s.con.execute(
            "INSERT INTO agent_cache(key, time, expires_at, artifact_json, decision_id)"
            " VALUES (?, ?, ?, '{}', NULL)",
            (key, PAST, expires),
        )


def cache_keys(state_dir: Path) -> list[str]:
    with open_state(state_dir) as s:
        return [r[0] for r in s.con.execute("SELECT key FROM agent_cache ORDER BY key")]


def meta(state_dir: Path, key: str) -> Any:
    with open_state(state_dir) as s:
        found = s.con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchall()
    return found[0][0] if found else None


def put_meta(state_dir: Path, key: str, value: Any) -> None:
    with open_state(state_dir) as s, s.write():
        s.con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))


def dead_owner() -> dict[str, Any]:
    return {"pid": os.getpid(), "start": "1", "boot_id": procinfo.boot_id()}


def live_owner() -> dict[str, Any]:
    pid, start, boot = live_identity()
    return {"pid": pid, "start": start, "boot_id": boot}


def make_tmp(state_dir: Path, name: str, owner: dict[str, Any] | None) -> Path:
    folder = state_dir / "tmp"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    d = folder / name
    d.mkdir(mode=0o700)
    if owner is not None:
        (d / "owner").write_text(json.dumps(owner))
    return d


def tmp_names(state_dir: Path) -> list[str]:
    folder = state_dir / "tmp"
    return sorted(os.listdir(folder)) if folder.is_dir() else []


def log_events(state_dir: Path) -> list[dict[str, Any]]:
    path = state_dir / "log.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines() if line]
