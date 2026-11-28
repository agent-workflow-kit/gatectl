"""Golden hook payloads (``tests/golden/hooks/<name>.json``): the parsed payload a hook reads on
stdin must equal the file, and the file must validate against its schema in ``schemas/hooks``."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from tests import schema_util

DIRECTORY = Path(__file__).resolve().parent / "golden" / "hooks"
SCHEMA_OF = {
    "hook-post-outcome": "hooks/post-outcome",
    "hook-post-state-change-set": "hooks/post-state-change",
    "hook-post-state-change-miss": "hooks/post-state-change",
}


def load(name: str) -> dict[str, Any]:
    document = json.loads((DIRECTORY / f"{name}.json").read_text(encoding="ascii"))
    schema_util.assert_valid(SCHEMA_OF[name], document)
    return document  # type: ignore[no-any-return]


def assert_golden(name: str, actual: Mapping[str, Any]) -> None:
    assert dict(actual) == load(name), f"{name}: payload differs from the golden file"
