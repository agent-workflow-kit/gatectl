from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from gatectl.gateway import SubprocessGateway
from tests import crontab_guard
from tests.proc_util import Tracker


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point HOME and the XDG dirs at a private directory so no test reads the user's config."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    return home


@pytest.fixture
def tracker() -> Iterator[Tracker]:
    """Records every process a test starts; kills exactly those on teardown, fails on a leak."""
    t = Tracker()
    yield t
    leaked = t.teardown()
    assert not leaked, f"processes outlived the test (killed by their recorded handle): {leaked}"


@pytest.fixture(autouse=True)
def crontab_only_fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """No test may reach the real crontab (see tests/crontab_guard.py); yields the fake's state
    file (absent until something installs a crontab)."""
    state = tmp_path / "fake-crontab" / "crontab"
    state.parent.mkdir()
    monkeypatch.setenv(crontab_guard.STATE_VAR, str(state))
    monkeypatch.delenv("GATECTL_FAKE_CRONTAB_FAIL", raising=False)
    monkeypatch.setenv("PATH", f"{crontab_guard.FAKE_DIR}{os.pathsep}{os.environ.get('PATH', '')}")
    crontab_guard.ATTEMPTS.clear()
    monkeypatch.setattr(
        SubprocessGateway, "start", crontab_guard.guarded_start(SubprocessGateway.start)
    )
    yield state
    assert not crontab_guard.ATTEMPTS, "a test tried to run the real crontab"
