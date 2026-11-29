"""The guard that keeps every test away from the real crontab.

Two layers, both installed for every test by the autouse fixture in ``tests/conftest.py``:

1. PATH starts with ``tests/fakecrontab`` and ``GATECTL_FAKE_CRONTAB`` names a file in the test's
   scratch directory, so a bare ``crontab`` resolves to the fake program, which also refuses
   (exit 97) when that variable is missing.
2. ``SubprocessGateway.start`` (the only door gatectl has to a child process) refuses any spec
   whose program is named ``crontab`` and does not resolve, through the PATH the child would
   get, to a file in ``tests/fakecrontab``. The refusal raises ``RealCrontabTouched``, a
   ``BaseException`` that no ``except Exception`` in the code under test can swallow, and the
   fixture fails the test again at teardown from the recorded attempts.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from gatectl.gateway import Child, ChildSpec, SubprocessGateway

FAKE_DIR = Path(__file__).resolve().parent / "fakecrontab"
STATE_VAR = "GATECTL_FAKE_CRONTAB"


# Programs refused so far in the current test; the autouse fixture fails the test if it is not
# empty at teardown (the one test that probes the guard on purpose clears it).
ATTEMPTS: list[str] = []


class RealCrontabTouched(BaseException):
    """A test tried to start a program called ``crontab`` that is not the fake."""


def is_fake(spec: ChildSpec) -> bool:
    """True when ``spec`` is not a ``crontab`` call, or is one that resolves to the fake."""
    program = spec.argv[0]
    if os.path.basename(program) != "crontab":
        return False
    path = (spec.env if spec.env is not None else os.environ).get("PATH", "")
    found = program if "/" in program else shutil.which(program, path=path)
    if found is None:  # not found: Popen fails with ENOENT, nothing runs
        return True
    return os.path.realpath(found) == str(FAKE_DIR / "crontab")


def guarded_start(original: object) -> object:
    def start(self: SubprocessGateway, spec: ChildSpec) -> Child:
        if os.path.basename(spec.argv[0]) == "crontab" and not is_fake(spec):
            ATTEMPTS.append(spec.argv[0])
            raise RealCrontabTouched(
                "a test tried to run the REAL crontab; tests may only use tests/fakecrontab"
            )
        return original(self, spec)  # type: ignore[operator, no-any-return]

    return start
