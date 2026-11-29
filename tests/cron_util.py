"""Helpers for the cron tests: an in-memory ``crontab`` behind the fake gateway."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from gatectl import cron
from gatectl.context import Context
from gatectl.gateway import ChildSpec
from tests.fake_gateway import FakeGateway, FakeResult

START = "# gatectl managed"
END = "# gatectl managed end"
HOME = "/home/example"
PATH_LINE = f"PATH={HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
RECONCILE = "*/15 * * * * gatectl reconcile --quiet"
PRUNE = "17 3 * * * gatectl prune --quiet"


def block(*, xdg: str | None = None, home: str = HOME) -> list[str]:
    """The expected block lines, markers included."""
    lines = [START, f"PATH={home}/.local/bin:/usr/local/bin:/usr/bin:/bin"]
    if xdg is not None:
        lines.append(f"XDG_STATE_HOME={xdg}")
    return [*lines, RECONCILE, PRUNE, END]


@dataclass
class FakeCrontab:
    """A scripted ``crontab``: ``content`` is the table (None: the user has none)."""

    content: bytes | None = None
    list_result: FakeResult | None = None  # overrides ``-l``
    write_result: FakeResult | None = None  # overrides ``-`` (its code and streams)
    gateway: FakeGateway = field(init=False)

    def __post_init__(self) -> None:
        self.gateway = FakeGateway(script=self._script)

    def _script(self, spec: ChildSpec) -> FakeResult:
        if spec.argv[1:] == ("-l",):
            if self.list_result is not None:
                return self.list_result
            current = self.table()
            if current is None:
                return FakeResult(returncode=1, stderr=b"no crontab for tester\n")
            return FakeResult(stdout=current)
        assert spec.argv[1:] == ("-",), spec.argv
        return self.write_result or FakeResult()

    def table(self) -> bytes | None:
        """The table after every successful write so far."""
        current = self.content
        for child in self.gateway.children:
            if child.spec.argv[1:] == ("-",) and child.poll() == 0:
                current = child.stdin_written
        return current

    @property
    def writes(self) -> int:
        return sum(1 for s in self.gateway.calls if s.argv[1:] == ("-",))


def environ(**extra: str) -> dict[str, str]:
    return {"HOME": HOME, **extra}


def context(action: str, *, dry_run: bool = False) -> Context:
    import argparse

    return Context(
        command="cron",
        args=argparse.Namespace(action=action, dry_run=dry_run),
        json=True,
        config=None,
        verbose=False,
        quiet=False,
        actor=None,
        decision_ids=(),
        stdin_tty=False,
    )


def run(
    fake: FakeCrontab, action: str, *, dry_run: bool = False, env: Mapping[str, str] | None = None
) -> Any:
    """Run the handler against ``fake``; returns the Result (errors propagate)."""
    return cron.run(
        context(action, dry_run=dry_run),
        cron.Env(gateway=fake.gateway, environ=environ() if env is None else env),
    )
