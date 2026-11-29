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
    (
        "home path",
        re.compile(r"(?:^|[\s\"'=(:\[,])(?:/home/|/Users/|/root/|/mnt/|/storage/|~/)"),
    ),
    ("windows home path", re.compile(r"(?i)\b[a-z]:[\\/]+users[\\/]")),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,}|xox[abprs]-\S+)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("private key", re.compile(r"-----BEGIN")),
    (
        "credential assignment",
        re.compile(
            r"(?i)\b(?:token|secret|passw(?:or)?d|api[_-]?key)[\"']?\s*[:=]\s*[\"']?[^\s#\"']+"
        ),
    ),
    (
        "env-style secret",
        re.compile(r"\b[A-Z][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*=\S+"),
    ),
    ("bearer", re.compile(r"(?i)\bbearer\s+\S{8,}")),
    ("basic auth", re.compile(r"(?i)\bauthorization\W+basic\s+\S{6,}")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("email", re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("long hex", re.compile(r"\b[0-9a-f]{32,}\b")),
)
URL_HOST = re.compile(r"\b(?:https?|ssh|git|ftp)://(?:[^/@\s]*@)?([^/:\s\"')]+)")
# Any dotted name is a possible host; only these last labels (file extensions and the field
# paths the examples use) are not.
BARE_HOST = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,})\b")
NON_HOST_SUFFIXES = {"md", "sh", "yaml", "yml", "json", "py", "toml", "txt", "state", "approvals"}


def forbidden_findings(text: str) -> list[str]:
    found = [name for name, pattern in FORBIDDEN if pattern.search(text)]
    hosts = {m.lower() for m in URL_HOST.findall(text)}
    hosts |= {
        m.group(0).lower()
        for m in BARE_HOST.finditer(text)
        if m.group(1).lower() not in NON_HOST_SUFFIXES
    }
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
        "ip 10.0.0.12",
        'body {"api_key": "abcdef123456"}',
        'body {"password": "abcdef123456"}',
        "export SERVICE_SECRET=abcdef123456",
        "export DEPLOY_KEY=abcdef123456",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc",
        "key sk-ant-api03-abcdefghijklmnop",
        "path /mnt/data/work",
        "path /storage/work/repo",
        "path C:\\Users\\someone\\bin",
        "host build01.example.org",
        "host db.svc.cluster.example",
        "url ci.mycompany.xyz",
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
        "ci.state and review.approvals, README.md, docs/interface.md, config.yaml",
        "version 0.8 and threshold: 0.8",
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


def _comments(path: Path) -> str:
    return "\n".join(
        line for line in _text(path).splitlines() if line.lstrip().startswith("#")
    ).lower()


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_comments_explain_state_input_and_the_hook(path: Path) -> None:
    comments = _comments(path)
    for word in ("shadow", "input", "revision", "hook", "gatectl check", "gatectl validate"):
        assert word in comments, word


def test_the_agent_example_documents_the_recursion_guard() -> None:
    assert "exclude_kinds: [gate-check]" in _comments(EXAMPLES / "agent-backed.yaml")


def test_the_script_example_documents_and_uses_applies_when() -> None:
    path = EXAMPLES / "script-and-rule.yaml"
    assert "applies_when" in _comments(path)
    assert _doc(path)["policies"]["scope-gate"]["applies_when"]


HOOK_BLOCK = re.compile(
    r'cmd: "gatectl check (?P<policy>[a-z-]+) --timeout (?P<cli>\d+)"'
    r"\s*\n#\s+timeout: (?P<hook>\d+)"
)


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_example_hook_timeout_leaves_more_than_30_seconds_of_margin(path: Path) -> None:
    text = _text(path)
    match = HOOK_BLOCK.search(text)
    assert match, "no HOOK block with a cmd and a timeout"
    assert match["policy"] in _doc(path)["policies"]
    assert int(match["hook"]) - int(match["cli"]) > 30


# --- the TRY IT payloads --------------------------------------------------------------------

TRY_IT = re.compile(r"^#\s+echo '(?P<payload>\{.*\})' \| gatectl check (?P<policy>[a-z-]+)$", re.M)
JSON_TYPES = {"string": str, "integer": int, "boolean": bool, "object": dict}


def _try_it(path: Path) -> tuple[str, dict[str, Any]]:
    matches = TRY_IT.findall(_text(path))
    assert len(matches) == 1, "the TRY IT payload must be one `echo '...' | gatectl check` line"
    payload, policy = matches[0]
    doc = json.loads(payload)
    assert isinstance(doc, dict)
    return policy, doc


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.name)
def test_try_it_payload_parses_and_satisfies_the_declared_input(path: Path) -> None:
    policy, payload = _try_it(path)
    declared = _doc(path)["policies"][policy]["input"]
    assert set(declared["require"]) <= set(payload)
    for key, kind in declared["types"].items():
        if key in payload:
            assert type(payload[key]) is JSON_TYPES[kind], key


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


# --- the decisions the examples give -------------------------------------------------------


def _check(
    scratch: Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Run the real ``check`` on an example in shadow, with the fake session and no model run."""
    cfg = scratch / "cfg" / "config.yaml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_text(EXAMPLES / name).replace(SCRIPT_PLACEHOLDER, str(EXAMPLES)), "utf-8")
    write(cfg.parent / "config.d" / "session.yaml", {"session_cmd": [str(FAKE_SESSION)]})
    policy, _ = _try_it(EXAMPLES / name)
    source = scratch / "input.json"
    source.write_text(json.dumps(payload), encoding="utf-8")
    code = main(["check", policy, "--config", str(cfg), "--input", str(source)])
    result = json.loads(capsys.readouterr().out)
    assert code == 0, result  # shadow never blocks
    assert result["shadow"] is True and result["enforced"] is False
    return result


def _verdicts(result: dict[str, Any]) -> dict[str, str]:
    return {c["name"]: c["verdict"] for c in result["checks"]}


def test_merge_ready_allows_a_green_approved_change(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, payload = _try_it(EXAMPLES / "rule-only.yaml")
    result = _check(scratch, capsys, "rule-only.yaml", payload)
    assert result["decision"] == "allow"
    assert _verdicts(result) == {"ci-green": "allow", "approved": "allow"}


def test_merge_ready_denies_when_ci_is_not_green(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, payload = _try_it(EXAMPLES / "rule-only.yaml")
    payload["ci"] = {"state": "failing"}
    result = _check(scratch, capsys, "rule-only.yaml", payload)
    assert result["decision"] == "deny"
    assert _verdicts(result)["ci-green"] == "deny"


def test_merge_ready_escalates_when_approvals_are_below_the_threshold(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The example escalates (never denies) a change with too few approvals.
    _, payload = _try_it(EXAMPLES / "rule-only.yaml")
    payload["review"] = {"approvals": 0}
    result = _check(scratch, capsys, "rule-only.yaml", payload)
    assert result["decision"] == "escalate"
    assert _verdicts(result)["approved"] == "escalate"


def test_scope_gate_allows_a_small_change_through_the_real_script(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, payload = _try_it(EXAMPLES / "script-and-rule.yaml")
    result = _check(scratch, capsys, "script-and-rule.yaml", payload)
    assert result["decision"] == "allow"
    assert _verdicts(result) == {"small-change": "allow", "scope": "allow"}


def test_scope_gate_escalates_a_large_change(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, payload = _try_it(EXAMPLES / "script-and-rule.yaml")
    payload["files_changed"] = 51
    result = _check(scratch, capsys, "script-and-rule.yaml", payload)
    assert result["decision"] == "escalate"
    assert _verdicts(result)["small-change"] == "escalate"


def test_respond_auto_escalates_a_sensitive_change_without_a_model_run(
    scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, payload = _try_it(EXAMPLES / "agent-backed.yaml")
    payload["sensitive"] = True
    result = _check(scratch, capsys, "agent-backed.yaml", payload)
    assert result["decision"] == "escalate"
    verdicts = _verdicts(result)
    assert verdicts["not-sensitive"] == "escalate"
    assert verdicts["reviewer"] == "skipped"
