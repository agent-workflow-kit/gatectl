"""The session sweep of ``reconcile`` (work in progress: filled in by the next step)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from gatectl.gateway import Gateway
from gatectl.tmpsweep import Refusal


@dataclass(frozen=True)
class Limits:
    list_timeout: float = 5.0
    stop_timeout: float = 15.0
    forget_timeout: float = 5.0
    kill_grace: float = 2.0


@dataclass
class SweepResult:
    checked: bool = False
    list_failed: bool = False
    stopped: int = 0
    forgotten: int = 0
    notes: list[Refusal] = field(default_factory=list)
    notes_dropped: int = 0


def sweep(
    gw: Gateway,
    session_cmd: tuple[str, ...],
    environ: Mapping[str, str],
    state_dir: Any,
    *,
    dry_run: bool,
    limits: Limits,
) -> SweepResult:
    return SweepResult()
