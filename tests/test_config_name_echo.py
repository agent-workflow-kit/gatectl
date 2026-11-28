"""A caller-supplied ``--config`` file name is never echoed; default and drop-in names are."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from gatectl.config import load_config
from gatectl.errors import ConfigInvalidError, InternalError
from tests.command_util import CANARY, isolate, rule, run
from tests.config_util import write

BAD_YAML = "a: [unclosed\n"
GOOD = {"policies": {"p": {"checks": [rule()]}}}

# Names a file system accepts (no "/" and no NUL), each carrying the canary.
HOSTILE_NAMES = {
    "control": f"{CANARY}\x01\x02\x7f.yaml",
    "newline": f"{CANARY}\nforged: line.yaml",
    "ansi": f"{CANARY}\x1b[31m\x1b]0;x\x07.yaml",
    "bidi": f"{CANARY}‮⁦.yaml",
    "long": CANARY + "z" * 200 + ".yaml",
    "plain": f"{CANARY}.yaml",
    "undecodable": CANARY + os.fsdecode(b"\xff\xfe") + ".yaml",
}

COMMANDS = {
    "check": ["check", "p", "--input", "x"],
    "validate": ["validate"],
    "validate-probe": ["validate", "--probe"],
    "policies": ["policies"],
    "decisions": ["decisions"],
    "show": ["show", "d-0000000000000000"],
    "stats": ["stats"],
    "set": ["set", "p", "shadow", "--actor", "human:ann"],
    "outcome": ["outcome", "d-0000000000000000", "agree"],
    "export": ["export"],
    "export-log": ["export", "--log"],
}


@pytest.fixture
def state_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    return isolate(monkeypatch, tmp_path)


def _everything(state_dir: Path, out: str, err: str) -> str:
    parts = [out, err]
    for name in ("audit.jsonl", "log.jsonl"):
        path = state_dir / name
        if path.exists():
            parts.append(path.read_bytes().decode("ascii", "replace"))
    return "\n".join(parts)


def _leaks(text: str, name: str) -> bool:
    # The canary, the name or its JSON-escaped form, or any run of its tail.
    return CANARY in text or name in text or json.dumps(name) in text or "zzzzzzzz" in text


@pytest.mark.parametrize("command", sorted(COMMANDS))
@pytest.mark.parametrize("kind", ["invalid", "missing", "valid"])
@pytest.mark.parametrize("label", sorted(HOSTILE_NAMES))
def test_a_hostile_config_name_never_appears_anywhere(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    state_dir: Path,
    label: str,
    kind: str,
    command: str,
) -> None:
    name = HOSTILE_NAMES[label]
    path = tmp_path / "cfg" / name
    if kind == "invalid":
        write(path, BAD_YAML)
    elif kind == "valid":
        write(path, GOOD)
    argv = [*COMMANDS[command], "--config", str(path), "--json"]
    code, out, err = run(capsys, argv)
    if kind != "valid" and not command.startswith("export"):  # export reads no config
        assert code != 0
    assert not _leaks(_everything(state_dir, out, err), name)


@pytest.mark.parametrize("command", ["validate", "policies", "check"])
def test_a_hostile_config_name_in_a_hostile_directory_is_not_echoed_either(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path, command: str
) -> None:
    path = tmp_path / f"d{CANARY}" / "cfg.yaml"
    write(path, BAD_YAML)
    code, out, err = run(capsys, [*COMMANDS[command], "--config", str(path), "--json"])
    assert code == 2
    assert CANARY not in _everything(state_dir, out, err)


def test_the_stderr_line_and_envelope_name_the_explicit_file_by_a_fixed_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    path = write(tmp_path / "mine.yaml", BAD_YAML)
    code, out, err = run(capsys, ["policies", "--config", str(path)])
    assert code == 2
    assert "mine" not in out + err
    assert "the --config file" in out + err


def test_an_invalid_explicit_config_keeps_the_line_number(tmp_path: Path) -> None:
    path = write(tmp_path / "mine.yaml", "a: 1\nb: [x\n")
    with pytest.raises(ConfigInvalidError) as info:
        load_config(str(path), environ={})
    text = str(info.value)
    assert text.startswith("the --config file: invalid YAML at line ")
    assert "mine" not in text and str(tmp_path) not in text


@pytest.mark.parametrize("what", ["missing", "directory"])
def test_an_unreadable_explicit_config_is_named_by_the_fixed_text(
    tmp_path: Path, what: str
) -> None:
    path = tmp_path / "mine.yaml"
    if what == "directory":
        path.mkdir()
    with pytest.raises(InternalError) as info:
        load_config(str(path), environ={})
    assert str(info.value) == "the --config file is unreadable"


def test_a_too_large_explicit_config_is_named_by_the_fixed_text(tmp_path: Path) -> None:
    path = tmp_path / "mine.yaml"
    path.write_text("#" * (1024 * 1024 + 1), encoding="utf-8")
    with pytest.raises(ConfigInvalidError) as info:
        load_config(str(path), environ={})
    assert str(info.value) == "the --config file: file is too large"


def test_the_default_config_is_still_named(tmp_path: Path) -> None:
    write(tmp_path / "xdg" / "gatectl" / "config.yaml", BAD_YAML)
    env = {"XDG_CONFIG_HOME": str(tmp_path / "xdg"), "HOME": str(tmp_path)}
    with pytest.raises(ConfigInvalidError) as info:
        load_config(None, environ=env)
    assert str(info.value).startswith("config.yaml: invalid YAML at line ")


def test_a_default_config_that_is_a_directory_is_named(tmp_path: Path) -> None:
    (tmp_path / "xdg" / "gatectl" / "config.yaml").mkdir(parents=True)
    env = {"XDG_CONFIG_HOME": str(tmp_path / "xdg"), "HOME": str(tmp_path)}
    with pytest.raises(InternalError) as info:
        load_config(None, environ=env)
    assert str(info.value) == "config.yaml is unreadable"


@pytest.mark.parametrize("explicit", [True, False])
def test_a_drop_in_is_named_by_its_listed_name(tmp_path: Path, explicit: bool) -> None:
    base = tmp_path / "xdg" / "gatectl"
    write(base / "config.yaml", {})
    write(base / "config.d" / "10-mine.yaml", BAD_YAML)
    env = {"XDG_CONFIG_HOME": str(tmp_path / "xdg"), "HOME": str(tmp_path)}
    arg = str(base / "config.yaml") if explicit else None
    with pytest.raises(ConfigInvalidError) as info:
        load_config(arg, environ=env)
    assert str(info.value).startswith("10-mine.yaml: invalid YAML at line ")


def test_a_hostile_drop_in_name_is_sanitized_and_capped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], state_dir: Path
) -> None:
    name = f"{CANARY}\x1b[31m‮" + "q" * 200 + ".yaml"
    write(tmp_path / "cfg" / "config.yaml", {})
    write(tmp_path / "cfg" / "config.d" / name, BAD_YAML)
    code, out, err = run(
        capsys, ["validate", "--config", str(tmp_path / "cfg" / "config.yaml"), "--json"]
    )
    assert code == 2
    text = _everything(state_dir, out, err)
    assert CANARY in text  # a drop-in is found by gatectl itself: named
    assert "\x1b" not in text and "‮" not in text
    assert "q" * 65 not in text


def test_an_undecodable_drop_in_name_is_sanitized(tmp_path: Path) -> None:
    name = CANARY + os.fsdecode(b"\xff") + ".yaml"
    write(tmp_path / "cfg" / "config.yaml", {})
    write(tmp_path / "cfg" / "config.d" / name, BAD_YAML)
    with pytest.raises(ConfigInvalidError) as info:
        load_config(str(tmp_path / "cfg" / "config.yaml"), environ={})
    assert "\udcff" not in str(info.value)


def _cfg_with_dropins(tmp_path: Path) -> tuple[Path, Path]:
    cfg = tmp_path / "cfg"
    write(cfg / "config.yaml", {})
    return cfg / "config.yaml", cfg / "config.d"


def test_an_unreadable_drop_in_is_named_sanitized_without_a_raw_path(tmp_path: Path) -> None:
    main, dropins = _cfg_with_dropins(tmp_path)
    dropins.mkdir()
    (dropins / f"10-{CANARY}\x1b[31m.yaml").mkdir()  # a directory where a file belongs
    with pytest.raises(InternalError) as info:
        load_config(str(main), environ={})
    text = str(info.value)
    assert text.startswith("10-") and text.endswith(".yaml is unreadable")
    assert "\x1b" not in text and str(tmp_path) not in text


def test_a_too_large_drop_in_is_named_sanitized_without_a_raw_path(tmp_path: Path) -> None:
    main, dropins = _cfg_with_dropins(tmp_path)
    dropins.mkdir()
    (dropins / f"10-{CANARY}\x1b[31m.yaml").write_text("#" * (1024 * 1024 + 1), encoding="utf-8")
    with pytest.raises(ConfigInvalidError) as info:
        load_config(str(main), environ={})
    text = str(info.value)
    assert text.startswith("10-") and text.endswith(": file is too large")
    assert "\x1b" not in text and str(tmp_path) not in text


def test_a_config_d_that_is_a_regular_file_is_unreadable_by_the_fixed_name(
    tmp_path: Path,
) -> None:
    main, dropins = _cfg_with_dropins(tmp_path)
    dropins.write_text("x", encoding="utf-8")
    with pytest.raises(InternalError) as info:
        load_config(str(main), environ={})
    assert str(info.value) == "config.d is unreadable"
