"""Helpers for the ``prune`` tests: a fixed clock, a config, decisions of known fingerprints."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from gatectl import fingerprint as fingerprint_mod
from gatectl import prune
from gatectl.config import load_config
from gatectl.scope import Scope
from tests import schema_util
from tests.command_util import config_file, rule, run
from tests.history_util import FP

NOW = datetime(2026, 12, 1, tzinfo=UTC)
OLD = "2026-01-01T00:00:00.000000Z"  # 334 days before NOW
MID = "2026-11-24T12:00:00.000000Z"  # 6.5 days before NOW
RECENT = "2026-11-30T12:00:00.000000Z"  # 12 hours before NOW
PAST = "2026-01-01T00:00:00.000000Z"
FUTURE = "2999-01-01T00:00:00.000000Z"
REPO = "github.com/org/repo"


def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """``prune`` reads its clock from ``Env.now``: pin it (and skip the pause between batches)."""
    monkeypatch.setattr(
        prune, "default_env", lambda: prune.Env(now=lambda: NOW, pause=lambda seconds: None)
    )


def policy_config(
    tmp_path: Path, policies: dict[str, Any] | None = None, **top: Any
) -> dict[str, Any]:
    body = policies if policies is not None else {"p": {"checks": [rule()]}}
    return {"policies": body, **top}


def write_config(tmp_path: Path, data: dict[str, Any]) -> str:
    return config_file(tmp_path, data)


def current_fp(config_path: str, policy: str = "p", scope: str = "*") -> str:
    return fingerprint_mod.fingerprint_for(
        load_config(config_path), policy, Scope(scope, False, ())
    )


def prune_run(
    capsys: pytest.CaptureFixture[str], config_path: str, *args: str
) -> tuple[int, dict[str, Any], str]:
    """Run ``gatectl prune --json``; (exit code, parsed stdout or {}, stderr)."""
    code, out, err = run(capsys, ["prune", "--json", "--config", config_path, *args])
    document = json.loads(out) if out.strip() else {}
    if document and "error" not in document:
        schema_util.assert_valid("cli/prune", document)
    return code, document, err


def count(state_dir: Path, table: str) -> int:
    con = sqlite3.connect(f"file:{state_dir / 'state.db'}?mode=ro", uri=True)
    try:
        return int(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608
    finally:
        con.close()


def ids_in(state_dir: Path) -> set[str]:
    con = sqlite3.connect(f"file:{state_dir / 'state.db'}?mode=ro", uri=True)
    try:
        return {r[0] for r in con.execute("SELECT id FROM decisions")}
    finally:
        con.close()


def audit_prunes(state_dir: Path) -> list[dict[str, Any]]:
    path = state_dir / "audit.jsonl"
    if not path.exists():
        return []
    lines = [json.loads(x) for x in path.read_text(encoding="ascii").splitlines() if x]
    return [x for x in lines if x["action"] == "prune"]


__all__ = [
    "FP",
    "FUTURE",
    "MID",
    "NOW",
    "OLD",
    "PAST",
    "RECENT",
    "REPO",
    "audit_prunes",
    "count",
    "current_fp",
    "fixed_clock",
    "ids_in",
    "policy_config",
    "prune_run",
    "write_config",
]
