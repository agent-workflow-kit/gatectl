"""The guard that keeps every test away from the real crontab.

Two layers, both installed for every test by the autouse fixture in ``tests/conftest.py``:

1. PATH starts with ``tests/fakecrontab`` and ``GATECTL_FAKE_CRONTAB`` names a file in the test's
   scratch directory, so a bare ``crontab`` resolves to the fake program, which also refuses
   (exit 97) when that variable is missing.
2. ``SubprocessGateway.start`` (the only door gatectl has to a child process) refuses any spec
   that names ``crontab`` (as the program, any other argv element such as ``env crontab``, or a
   word of a ``sh -c`` string) and either carries a ``PATH=`` assignment or does not resolve,
   through the PATH the child would get (the
   default path when it has none; empty and relative entries dropped), to the file in
   ``tests/fakecrontab``. The refusal raises ``RealCrontabTouched``, a
   ``BaseException`` that no ``except Exception`` in the code under test can swallow, and the
   fixture fails the test again at teardown from the recorded attempts.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path

from gatectl.gateway import Child, ChildSpec, SubprocessGateway

FAKE_DIR = Path(__file__).resolve().parent / "fakecrontab"
STATE_VAR = "GATECTL_FAKE_CRONTAB"


# Programs refused so far in the current test; the autouse fixture fails the test if it is not
# empty at teardown (the one test that probes the guard on purpose clears it).
ATTEMPTS: list[str] = []


class RealCrontabTouched(BaseException):
    """A test tried to start a program called ``crontab`` that is not the fake."""


# A program word "crontab", bare or with a directory, as a whole element or inside a shell string.
_TOKEN = re.compile(r"(?<![\w.+-])((?:[\w./+-]*/)?crontab)(?![\w.+-])")


# A ``PATH=value`` assignment: a whole argv element (``env PATH=/x crontab``) or a word of a shell
# string (``PATH=/x crontab -l``). It can redirect the lookup of ``crontab`` away from the PATH the
# guard checked, so a spec that names crontab and carries one is refused outright.
_PATH_ASSIGNMENT = re.compile(r"(?<![\w.+-])PATH=")


def _search_dirs(env: Mapping[str, str] | None) -> list[str]:
    """The directories Popen would search: the child's PATH (``os.defpath`` when it has none),
    without the empty and relative entries."""
    dirs = os.get_exec_path(dict(env) if env is not None else None)
    return [d for d in dirs if isinstance(d, str) and d and os.path.isabs(d)]


def _resolves_to_fake(token: str, env: Mapping[str, str] | None) -> bool:
    """True when ``token`` (a program name or path) runs the fake, or nothing at all."""
    if "/" in token:
        found: str | None = token  # a path is taken as given: Popen would run it
    else:
        found = None
        for d in _search_dirs(env):
            candidate = os.path.join(d, token)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                found = candidate
                break
    if found is None:  # not found: Popen fails with ENOENT, nothing runs
        return True
    return os.path.realpath(found) == str(FAKE_DIR / "crontab")


def is_fake(spec: ChildSpec) -> bool:
    """True when ``spec`` names no ``crontab`` anywhere (any argv element, or a word of a shell
    string), or every one it names resolves to the fake."""
    names_crontab = any(_TOKEN.search(element) for element in spec.argv)
    if names_crontab and any(_PATH_ASSIGNMENT.search(element) for element in spec.argv):
        return False
    for element in spec.argv:
        for token in _TOKEN.findall(element):
            if not _resolves_to_fake(token, spec.env):
                return False
    return True


def guarded_start(original: object) -> object:
    def start(self: SubprocessGateway, spec: ChildSpec) -> Child:
        if not is_fake(spec):
            ATTEMPTS.append(spec.argv[0])
            raise RealCrontabTouched(
                "a test tried to run the REAL crontab; tests may only use tests/fakecrontab"
            )
        return original(self, spec)  # type: ignore[operator, no-any-return]

    return start
