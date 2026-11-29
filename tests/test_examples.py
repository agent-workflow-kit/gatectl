"""The bundled example policies under ``examples/``.

Every example loads, matches ``schemas/config.json``, passes the real ``gatectl validate`` code
path (a scratch HOME and XDG, no real claude-session), starts in ``shadow``, declares an
``input`` with the revision key, and contains nothing private.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from gatectl.cli import main
from tests.config_util import write

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
SCHEMA = json.loads((ROOT / "schemas" / "config.json").read_text(encoding="utf-8"))
FAKE_SESSION = ROOT / "tests" / "fakebin" / "claude-session"

# The placeholder directory the examples use for the script they ship; the test points it at the
# real examples/ directory.
SCRIPT_PLACEHOLDER = "/opt/gatectl-examples"
REVISION_KEY = "head_sha"

CONFIGS = sorted(EXAMPLES.glob("*.yaml"))
EXPECTED = {"rule-only.yaml", "script-and-rule.yaml", "agent-backed.yaml"}


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _doc(path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(_text(path))
    assert isinstance(doc, dict)
    return doc


# --- the forbidden-content scanner ----------------------------------------------------------

ALLOWED_HOSTS = {"example.com", "www.example.com", "localhost"}
FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("home path", re.compile(r"(?:^|[\s\"'=(:\[,])(?:/home/|/Users/|/root/|~/)")),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,}|xox[abprs]-\S+)")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("private key", re.compile(r"-----BEGIN")),
    (
        "credential assignment",
        re.compile(r"(?i)\b(?:token|secret|passw(?:or)?d|api[_-]?key)\s*[:=]\s*[^\s#]+"),
    ),
    ("bearer", re.compile(r"(?i)\bbearer\s+\S{8,}")),
    ("email", re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("long hex", re.compile(r"\b[0-9a-f]{32,}\b")),
)
URL_HOST = re.compile(r"\b(?:https?|ssh|git|ftp)://(?:[^/@\s]*@)?([^/:\s\"')]+)")
BARE_HOST = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:com|org|net|io|dev|co|ai|app|cloud|local|internal|corp|lan|home"
    r"|intra|test|invalid)\b"
)


def forbidden_findings(text: str) -> list[str]:
    found = [name for name, pattern in FORBIDDEN if pattern.search(text)]
    hosts = {m.lower() for m in URL_HOST.findall(text)}
    hosts |= {m.group(0).lower() for m in BARE_HOST.finditer(text)}
    found += [f"host {h}" for h in sorted(hosts - ALLOWED_HOSTS)]
    return found


@pytest.mark.parametrize(
    "sample",
    [
        "path: /home/someone/bin/check",
        "path: /Users/someone/bin/check",
        "argv: [/root/check]",
        "script: ~/bin/check",
        "token: abcdef123456",
        "key ghp_0123456789abcdef0123",
        "key sk-0123456789abcdef0123",
        "Authorization: Bearer abcdefghijkl",
        "mail someone@example.com",
        "see https://git.internal.corp/org/repo",
        "host build01.corp",
        "url https://github.com/org/repo",
        "sha 0123456789abcdef0123456789abcdef01234567",
    ],
)
def test_the_scanner_flags_forbidden_content(sample: str) -> None:
    assert forbidden_findings(sample), sample


@pytest.mark.parametrize(
    "sample",
    [
        "repo: example.com/org/repo",
        "see https://example.com/docs and localhost",
        "when: [{path: ci.state, op: ne, value: passing}]",
        "argv: [/opt/gatectl-examples/check-scope.sh]",
    ],
)
def test_the_scanner_allows_generic_placeholders(sample: str) -> None:
    assert forbidden_findings(sample) == []


# --- the examples ---------------------------------------------------------------------------


def test_the_expected_examples_exist() -> None:
    assert {p.name for p in CONFIGS} == EXPECTED


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_matches_the_config_schema(path: Path) -> None:
    errors = [e.message for e in Draft202012Validator(SCHEMA).iter_errors(_doc(path))]
    assert errors == []


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_has_no_forbidden_content(path: Path) -> None:
    assert forbidden_findings(_text(path)) == []


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*")), ids=lambda p: p.name)
def test_every_file_under_examples_has_no_forbidden_content(path: Path) -> None:
    assert forbidden_findings(_text(path)) == []


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_policies_start_in_shadow_and_declare_the_revision_key(path: Path) -> None:
    policies = _doc(path).get("policies")
    assert isinstance(policies, dict) and policies
    for name, body in policies.items():
        assert body.get("state") == "shadow", name
        declared = body.get("input")
        assert isinstance(declared, dict), name
        assert REVISION_KEY in declared.get("require", []), name
        assert declared.get("types", {}).get(REVISION_KEY) == "string", name


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_comments_explain_state_input_and_the_hook(path: Path) -> None:
    comments = "\n".join(
        line for line in _text(path).splitlines() if line.lstrip().startswith("#")
    ).lower()
    for word in ("shadow", "input", "revision", "hook", "gatectl check", "gatectl validate"):
        assert word in comments, word


def test_the_example_script_is_executable_and_harmless() -> None:
    script = EXAMPLES / "check-scope.sh"
    assert stat.S_IMODE(script.stat().st_mode) & 0o111 == 0o111
    body = _text(script)
    assert body.startswith("#!/bin/sh\n")
    for risky in ("rm ", "curl", "wget", "sudo", "eval", "ssh"):
        assert risky not in body, risky
    assert re.findall(r">\s*(/\S+)", body.replace("cat > /dev/null", "")) == []


# --- the real validate code path ------------------------------------------------------------


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A private HOME and XDG tree, and no GATECTL_* variable."""
    for name in list(os.environ):
        if name.startswith("GATECTL_"):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    for sub in ("config", "state", "data", "cache"):
        (home / sub).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    return tmp_path


def _validate(
    scratch: Path, capsys: pytest.CaptureFixture[str], path: Path, *, session: str | None
) -> tuple[int, dict[str, Any]]:
    """Copy the example to a scratch config, point its script at examples/, run ``validate``."""
    cfg = scratch / "cfg" / "config.yaml"
    text = _text(path).replace(SCRIPT_PLACEHOLDER, str(EXAMPLES))
    cfg.parent.mkdir(parents=True)
    cfg.write_text(text, encoding="utf-8")
    if session is not None:
        write(cfg.parent / "config.d" / "session.yaml", {"session_cmd": [session]})
    code = main(["validate", "--json", "--config", str(cfg)])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_passes_validate_with_the_fake_session(
    scratch: Path, capsys: pytest.CaptureFixture[str], path: Path
) -> None:
    code, payload = _validate(scratch, capsys, path, session=str(FAKE_SESSION))
    assert (code, payload["problems"], payload["warnings"]) == (0, [], [])
    assert payload["valid"] is True


@pytest.mark.parametrize(
    "path", [p for p in CONFIGS if p.name != "agent-backed.yaml"], ids=lambda p: p.name
)
def test_a_policy_without_an_agent_check_validates_without_claude_session(
    scratch: Path, capsys: pytest.CaptureFixture[str], path: Path
) -> None:
    code, payload = _validate(scratch, capsys, path, session=None)
    assert code == 0 and payload["problems"] == []
    assert {w["code"] for w in payload["warnings"]} <= {"session_cmd_unresolved"}


def test_the_agent_example_without_claude_session_reports_only_session_cmd_unresolved(
    scratch: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The only finding is the documented one: with an agent check the unresolved session
    # command is a problem, never a different one.
    missing = str(scratch / "no-such-dir" / "claude-session")
    code, payload = _validate(scratch, capsys, EXAMPLES / "agent-backed.yaml", session=missing)
    assert code == 2
    assert {(p["code"], p["path"]) for p in payload["problems"]} == {
        ("session_cmd_unresolved", "session_cmd")
    }
    assert payload["warnings"] == []


def test_the_script_example_fails_validate_when_its_script_is_missing(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The test can fail: the placeholder only resolves because it is pointed at examples/.
    cfg = scratch / "cfg" / "config.yaml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(_text(EXAMPLES / "script-and-rule.yaml"), encoding="utf-8")
    code = main(["validate", "--json", "--config", str(cfg)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert "unresolved_argv0" in {p["code"] for p in payload["problems"]}
