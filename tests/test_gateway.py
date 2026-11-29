"""The real gateway, exercised with real (tiny Python) children.

Every child that is started is stopped through its own handle (the pid captured at launch), in a
``finally``; nothing is ever killed by pattern.
"""

from __future__ import annotations

import copy
import io
import json
import os
import pickle
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import fields
from pathlib import Path

import pytest

from gatectl.gateway import (
    Child,
    ChildSpec,
    Gateway,
    Stdio,
    SubprocessGateway,
    read_capped,
)
from tests.proc_util import Tracker

PY = sys.executable


def py(code: str, *args: str) -> tuple[str, ...]:
    return (PY, "-c", code, *args)


@contextmanager
def started(gw: Gateway, spec: ChildSpec) -> Iterator[Child]:
    """Start a child; always kill its group (if own) and reap it by its recorded pid."""
    child = gw.start(spec)
    try:
        yield child
    finally:
        if child.own_group:
            child.signal_group(signal.SIGKILL)
        else:
            if child.poll() is None:
                os.kill(child.pid, signal.SIGKILL)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()
        child.wait(timeout=10)


def spec(argv: tuple[str, ...], **kw: object) -> ChildSpec:
    fields: dict[str, object] = {
        "stdin": Stdio.DEVNULL,
        "stdout": Stdio.PIPE,
        "stderr": Stdio.DEVNULL,
    }
    fields.update(kw)
    return ChildSpec(argv, **fields)  # type: ignore[arg-type]


def output(child: Child) -> bytes:
    assert child.stdout is not None
    return read_capped(child.stdout, 1 << 20).data


# --- the spec: nothing is implicit ---------------------------------------------------------


def test_spec_requires_all_three_streams_explicitly() -> None:
    with pytest.raises(TypeError):
        ChildSpec(("x",))  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ChildSpec(("x",), stdin=Stdio.DEVNULL, stdout=Stdio.PIPE)  # type: ignore[call-arg]


@pytest.mark.parametrize("bad", [None, 0, 1, 2, -1, "pipe", True, object()])
@pytest.mark.parametrize("which", ["stdin", "stdout", "stderr"])
def test_spec_rejects_anything_but_devnull_or_pipe(which: str, bad: object) -> None:
    fields: dict[str, object] = {"stdin": Stdio.DEVNULL, "stdout": Stdio.DEVNULL}
    fields["stderr"] = Stdio.DEVNULL
    fields[which] = bad
    with pytest.raises(ValueError, match=which):
        ChildSpec(("x",), **fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "argv",
    [(), [], "ls -l", b"ls", ("",), ("ls", 3), ("ls", "a\x00b"), ("a\x00",), None],
)
def test_spec_rejects_bad_argv(argv: object) -> None:
    with pytest.raises(ValueError, match="argv"):
        ChildSpec(
            argv,  # type: ignore[arg-type]
            stdin=Stdio.DEVNULL,
            stdout=Stdio.DEVNULL,
            stderr=Stdio.DEVNULL,
        )


def test_spec_accepts_a_list_and_freezes_it() -> None:
    s = ChildSpec(
        ["a", "b"],  # type: ignore[arg-type]
        stdin=Stdio.DEVNULL,
        stdout=Stdio.DEVNULL,
        stderr=Stdio.DEVNULL,
    )
    assert s.argv == ("a", "b")


def test_spec_rejects_non_string_env() -> None:
    with pytest.raises(ValueError, match="env"):
        spec(("x",), env={"A": 1})
    with pytest.raises(ValueError, match="env"):
        spec(("x",), env={"A=B": "1"})
    with pytest.raises(ValueError, match="env"):
        spec(("x",), env={"A": "a\x00"})


def test_spec_env_is_read_only_and_hashable() -> None:
    env = {"A": "1"}
    s = spec(("x",), env=env)
    env["B"] = "2"  # the caller's dict is not shared with the spec
    assert dict(s.env or {}) == {"A": "1"}
    with pytest.raises(TypeError):
        s.env["C"] = "3"  # type: ignore[index]
    assert hash(s) == hash(spec(("x",), env={"A": "1"}))
    assert s == spec(("x",), env={"A": "1"})
    assert s != spec(("x",), env={"A": "2"})
    assert isinstance(hash(spec(("x",))), int)


def test_spec_repr_does_not_leak_env_values() -> None:
    assert "hunter2" not in repr(spec(("x",), env={"TOKEN": "hunter2"}))


@pytest.mark.parametrize("bad", [None, 0, 1, "yes"])
def test_spec_rejects_non_bool_own_group(bad: object) -> None:
    with pytest.raises(ValueError, match="own_group"):
        spec(("x",), own_group=bad)


@pytest.mark.parametrize("bad", [3, b"/tmp", Path("/tmp"), "a\x00b"])
def test_spec_rejects_bad_cwd(bad: object) -> None:
    with pytest.raises(ValueError, match="cwd"):
        spec(("x",), cwd=bad)


@pytest.mark.parametrize("bad", ["A=1", ["A"], 3, ("A", "1")])
def test_spec_rejects_non_mapping_env(bad: object) -> None:
    with pytest.raises(ValueError, match="env"):
        spec(("x",), env=bad)


def test_spec_fields_match_init_parameters() -> None:
    import inspect

    params = set(inspect.signature(ChildSpec.__init__).parameters) - {"self"}
    assert {f.name for f in fields(ChildSpec)} == params


# --- the real gateway -----------------------------------------------------------------------


def test_stdout_is_captured_and_stdin_devnull_reads_eof() -> None:
    code = "import sys; sys.stdout.write('[' + sys.stdin.read() + ']')"
    with started(SubprocessGateway(), spec(py(code))) as child:
        assert output(child) == b"[]"
        assert child.wait(timeout=10) == 0


def test_stdin_pipe_is_written_and_closed_by_the_caller() -> None:
    code = "import sys; sys.stdout.write(sys.stdin.read().upper())"
    with started(SubprocessGateway(), spec(py(code), stdin=Stdio.PIPE)) as child:
        assert child.stdin is not None
        child.stdin.write(b"abc")
        child.stdin.close()
        assert output(child) == b"ABC"


def test_unrequested_streams_are_not_exposed() -> None:
    with started(SubprocessGateway(), spec(py("pass"))) as child:
        assert child.stdin is None
        assert child.stderr is None
        assert child.stdout is not None


def test_stderr_pipe_is_separate_from_stdout() -> None:
    code = "import sys; sys.stdout.write('o'); sys.stderr.write('e')"
    with started(SubprocessGateway(), spec(py(code), stderr=Stdio.PIPE)) as child:
        assert child.stderr is not None
        assert read_capped(child.stderr, 100).data == b"e"
        assert output(child) == b"o"


def test_close_fds_a_parent_descriptor_is_not_inherited() -> None:
    r, w = os.pipe()
    os.set_inheritable(r, True)
    os.set_inheritable(w, True)
    try:
        code = (
            "import os, sys\n"
            "fd = int(sys.argv[1])\n"
            "try:\n"
            "    os.fstat(fd)\n"
            "    print('open')\n"
            "except OSError:\n"
            "    print('closed')\n"
        )
        with started(SubprocessGateway(), spec(py(code, str(r)))) as child:
            assert output(child).strip() == b"closed"
    finally:
        os.close(r)
        os.close(w)


def test_child_holds_no_descriptor_above_2_that_the_caller_had_open(tmp_path: Path) -> None:
    held = tmp_path / "held-by-caller"
    code = (
        "import os, json\n"
        "targets = []\n"
        "for n in os.listdir('/proc/self/fd'):\n"
        "    if int(n) > 2:\n"
        "        try:\n"
        "            targets.append(os.readlink('/proc/self/fd/' + n))\n"
        "        except OSError:\n"
        "            pass\n"
        "print(json.dumps(targets))\n"
    )
    r, w = os.pipe()
    with held.open("wb") as f:
        os.set_inheritable(f.fileno(), True)
        os.set_inheritable(r, True)
        try:
            with started(SubprocessGateway(), spec(py(code))) as child:
                targets = json.loads(output(child))
        finally:
            os.close(r)
            os.close(w)
    assert not [t for t in targets if t == str(held) or t.startswith("pipe:")]


def test_argv_is_never_run_through_a_shell(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    hostile = f"$(touch {marker}); `touch {marker}`; touch {marker}"
    code = "import sys; sys.stdout.write(sys.argv[1])"
    with started(SubprocessGateway(), spec(py(code, hostile))) as child:
        assert output(child).decode() == hostile
    assert not marker.exists()


def test_env_is_exactly_the_one_given_and_cwd_is_applied(tmp_path: Path) -> None:
    code = "import os, json; print(json.dumps([dict(os.environ), os.getcwd()]))"
    env = {"ONLY": "1"}
    with started(SubprocessGateway(), spec(py(code), env=env, cwd=str(tmp_path))) as child:
        seen, cwd = json.loads(output(child))
    assert seen["ONLY"] == "1"
    # Nothing of the caller's environment leaks in (the interpreter may add LC_CTYPE itself).
    assert not {"HOME", "PATH", "XDG_CONFIG_HOME"} & set(seen)
    assert cwd == str(tmp_path.resolve())


def test_empty_env_gives_the_child_no_home() -> None:
    code = "import os; print(os.environ.get('HOME'))"
    with started(SubprocessGateway(), spec(py(code), env={})) as child:
        assert output(child).strip() == b"None"


def test_env_none_inherits_the_callers_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATECTL_TEST_MARK", "yes")
    code = "import os; print(os.environ.get('GATECTL_TEST_MARK'))"
    with started(SubprocessGateway(), spec(py(code))) as child:
        assert output(child).strip() == b"yes"


def test_missing_binary_raises_file_not_found(tmp_path: Path) -> None:
    gw = SubprocessGateway()
    with pytest.raises(FileNotFoundError):
        gw.start(spec((str(tmp_path / "nope"),)))


def test_own_group_makes_the_child_a_group_leader() -> None:
    code = "import os; print(os.getpgid(0), os.getpid())"
    with started(SubprocessGateway(), spec(py(code), own_group=True)) as child:
        assert child.own_group
        pgid, pid = map(int, output(child).split())
        assert pgid == pid == child.pid
        assert pgid != os.getpgid(0)


def test_without_own_group_the_child_shares_ours() -> None:
    code = "import os; print(os.getpgid(0))"
    with started(SubprocessGateway(), spec(py(code))) as child:
        assert not child.own_group
        assert int(output(child)) == os.getpgid(0)


def test_signal_group_refuses_when_the_child_is_not_a_group_leader() -> None:
    with started(SubprocessGateway(), spec(py("import time; time.sleep(30)"))) as child:
        with pytest.raises(ValueError, match="own process group"):
            child.signal_group(signal.SIGTERM)
        assert child.poll() is None  # and nothing was signaled


def _zombie_or_missing(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return stat.rsplit(")", 1)[1].split()[0] == "Z"


def _gone(pgid: int, grandchild: int, deadline: float = 5.0) -> bool:
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        # killpg(.., 0) also succeeds for an unreaped zombie; that counts as gone.
        if _zombie_or_missing(grandchild):
            return True
        time.sleep(0.02)
    return False


def test_signal_group_kills_a_grandchild_that_ignores_sigterm() -> None:
    code = (
        "import subprocess, sys, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "g = subprocess.Popen([sys.executable, '-c',\n"
        "    'import signal, time;"
        " signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'],\n"
        "    stdin=subprocess.DEVNULL)\n"
        "print(g.pid, flush=True)\n"
        "time.sleep(30)\n"
    )
    with started(SubprocessGateway(), spec(py(code), own_group=True)) as child:
        assert child.stdout is not None
        grandchild = int(child.stdout.readline())
        assert os.getpgid(grandchild) == child.pid
        child.signal_group(signal.SIGTERM)
        time.sleep(0.2)
        assert child.poll() is None  # the leader ignores SIGTERM
        os.kill(grandchild, 0)  # and so does the grandchild: still alive
        child.signal_group(signal.SIGKILL)
        assert child.wait(timeout=10) == -signal.SIGKILL
        assert _gone(child.pid, grandchild), "the grandchild survived SIGKILL of the group"


def test_wait_exited_then_signal_group_sweeps_stragglers_before_reaping() -> None:
    code = (
        "import subprocess, sys\n"
        "g = subprocess.Popen([sys.executable, '-c',\n"
        "    'import signal, time;"
        " signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'],\n"
        "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)\n"
        "print(g.pid, flush=True)\n"
    )
    with started(SubprocessGateway(), spec(py(code), own_group=True)) as child:
        assert child.stdout is not None
        grandchild = int(child.stdout.readline())
        assert child.wait_exited(timeout=10) is True
        # Exited but not reaped: still a zombie the kernel can report on.
        assert os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        os.kill(grandchild, 0)  # the straggler is alive
        child.signal_group(signal.SIGKILL)  # works: the leader was not reaped
        assert child.wait(timeout=10) == 0
        assert _gone(child.pid, grandchild), "the straggler survived"


def test_wait_exited_is_true_after_reaping_and_false_while_running() -> None:
    with started(SubprocessGateway(), spec(py("import time; time.sleep(30)"))) as child:
        assert child.wait_exited(timeout=0.05) is False
        assert child.poll() is None
    with started(SubprocessGateway(), spec(py("pass"))) as child:
        assert child.wait(timeout=10) == 0
        assert child.wait_exited(timeout=0) is True


def test_wait_exited_without_timeout_blocks_until_exit() -> None:
    with started(SubprocessGateway(), spec(py("import time; time.sleep(0.2)"))) as child:
        assert child.wait_exited() is True
        assert child.wait(timeout=10) == 0


def test_signal_group_after_the_leader_was_reaped_is_a_no_op() -> None:
    with started(SubprocessGateway(), spec(py("pass"), own_group=True)) as child:
        assert child.wait(timeout=10) == 0
        child.signal_group(signal.SIGKILL)  # the group id may be reused: nothing is signaled


def test_wait_timeout_raises_and_poll_reports_running() -> None:
    with started(SubprocessGateway(), spec(py("import time; time.sleep(30)"))) as child:
        assert child.poll() is None
        with pytest.raises(TimeoutError):
            child.wait(timeout=0.05)


def test_gateway_satisfies_the_protocol() -> None:
    gw: Gateway = SubprocessGateway()
    assert gw is not None


# --- read_capped ----------------------------------------------------------------------------


def _stream(data: bytes) -> io.BytesIO:
    return io.BytesIO(data)


def test_read_capped_under_the_cap() -> None:
    r = read_capped(_stream(b"abc"), 10)
    assert (r.data, r.truncated) == (b"abc", False)


def test_read_capped_exactly_at_the_cap_is_not_truncated() -> None:
    r = read_capped(_stream(b"abcde"), 5)
    assert (r.data, r.truncated) == (b"abcde", False)


def test_read_capped_over_the_cap_keeps_the_prefix_and_flags_truncation() -> None:
    r = read_capped(_stream(b"abcdef"), 5)
    assert (r.data, r.truncated) == (b"abcde", True)


def test_read_capped_empty_stream() -> None:
    r = read_capped(_stream(b""), 5)
    assert (r.data, r.truncated) == (b"", False)


def test_read_capped_zero_cap_discards_everything() -> None:
    assert read_capped(_stream(b"x"), 0).truncated
    assert read_capped(_stream(b""), 0).truncated is False


def test_read_capped_negative_cap_is_an_error() -> None:
    with pytest.raises(ValueError, match="cap"):
        read_capped(_stream(b""), -1)


def test_read_capped_drains_a_huge_output_so_the_child_never_blocks() -> None:
    code = "import sys; sys.stdout.buffer.write(b'x' * 5_000_000)"
    with started(SubprocessGateway(), spec(py(code))) as child:
        assert child.stdout is not None
        r = read_capped(child.stdout, 1000)
        assert len(r.data) == 1000 and r.truncated
        assert child.wait(timeout=10) == 0


def test_read_capped_keeps_binary_data_intact() -> None:
    data = bytes(range(256)) + "é ".encode()
    r = read_capped(_stream(data), 10_000)
    assert r.data == data


def test_wait_exited_after_out_of_band_reap_makes_signal_group_a_noop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with started(SubprocessGateway(), spec(py("pass"), own_group=True)) as child:
        os.waitpid(child.pid, 0)  # someone else reaps the leader
        assert child.wait_exited(timeout=10) is True

        def boom(*_a: object) -> None:
            raise AssertionError("killpg on a possibly reused pid")

        monkeypatch.setattr("gatectl.gateway.os.killpg", boom)
        child.signal_group(signal.SIGKILL)


def test_child_spec_survives_deepcopy_and_pickle() -> None:
    original = spec(py("pass"), own_group=True, cwd="/tmp", env={"A": "1"})
    for clone in (copy.deepcopy(original), pickle.loads(pickle.dumps(original))):
        assert clone == original
        assert clone.env == {"A": "1"}
        with pytest.raises(TypeError):
            clone.env["B"] = "2"  # type: ignore[index]
    bare = spec(py("pass"))
    assert copy.deepcopy(bare) == bare


# --- a file as stdin, and a new session (detached hooks, #20) ---------------------------------


def test_stdin_file_is_the_files_content_and_seekable(tmp_path: Path) -> None:
    path = tmp_path / "payload.json"
    path.write_bytes(b'{"a": 1}')
    code = "import sys; sys.stdout.write(sys.stdin.read() + str(sys.stdin.seekable()))"
    s = ChildSpec(
        (sys.executable, "-c", code),
        stdin=Stdio.FILE,
        stdin_path=str(path),
        stdout=Stdio.PIPE,
        stderr=Stdio.DEVNULL,
    )
    with started(SubprocessGateway(), s) as child:
        assert child.stdin is None
        assert output(child) == b'{"a": 1}True'


def test_stdin_file_missing_raises_oserror(tmp_path: Path) -> None:
    s = ChildSpec(
        ("true",),
        stdin=Stdio.FILE,
        stdin_path=str(tmp_path / "nope"),
        stdout=Stdio.DEVNULL,
        stderr=Stdio.DEVNULL,
    )
    with pytest.raises(OSError):
        SubprocessGateway().start(s)


def test_stdin_file_does_not_follow_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "secret"
    target.write_bytes(b"x")
    link = tmp_path / "link"
    link.symlink_to(target)
    s = ChildSpec(
        ("true",),
        stdin=Stdio.FILE,
        stdin_path=str(link),
        stdout=Stdio.DEVNULL,
        stderr=Stdio.DEVNULL,
    )
    with pytest.raises(OSError):
        SubprocessGateway().start(s)


def test_stdin_file_and_path_go_together() -> None:
    with pytest.raises(ValueError, match="stdin_path"):
        ChildSpec(("x",), stdin=Stdio.FILE, stdout=Stdio.DEVNULL, stderr=Stdio.DEVNULL)
    with pytest.raises(ValueError, match="stdin_path"):
        ChildSpec(
            ("x",), stdin=Stdio.PIPE, stdin_path="/a", stdout=Stdio.DEVNULL, stderr=Stdio.DEVNULL
        )
    with pytest.raises(ValueError, match="stdin_path"):
        ChildSpec(
            ("x",), stdin=Stdio.FILE, stdin_path="a\x00b", stdout=Stdio.DEVNULL,
            stderr=Stdio.DEVNULL,
        )  # fmt: skip


@pytest.mark.parametrize("which", ["stdout", "stderr"])
def test_only_stdin_may_be_a_file(which: str) -> None:
    kw: dict[str, object] = {"stdin": Stdio.DEVNULL, "stdout": Stdio.DEVNULL}
    kw["stderr"] = Stdio.DEVNULL
    kw[which] = Stdio.FILE
    with pytest.raises(ValueError, match=which):
        ChildSpec(("x",), **kw)  # type: ignore[arg-type]


def test_new_session_makes_the_child_a_session_and_group_leader() -> None:
    code = "import os; print(os.getsid(0), os.getpgid(0), os.getpid())"
    with started(SubprocessGateway(), spec(py(code), new_session=True)) as child:
        assert child.own_group
        sid, pgid, pid = map(int, output(child).split())
        assert sid == pgid == pid == child.pid
        assert sid != os.getsid(0)


def test_new_session_child_can_be_signalled_as_a_group() -> None:
    with started(
        SubprocessGateway(), spec(py("import time; time.sleep(30)"), new_session=True)
    ) as child:
        child.signal_group(signal.SIGKILL)
        assert child.wait(timeout=10) == -signal.SIGKILL


def test_spec_rejects_non_bool_new_session_and_pickles() -> None:
    with pytest.raises(ValueError, match="new_session"):
        ChildSpec(("x",), stdin=Stdio.DEVNULL, stdout=Stdio.DEVNULL, stderr=Stdio.DEVNULL,
                  new_session=1)  # type: ignore[arg-type]  # fmt: skip
    s = ChildSpec(
        ("x",),
        stdin=Stdio.FILE,
        stdin_path="/a",
        stdout=Stdio.DEVNULL,
        stderr=Stdio.DEVNULL,
        new_session=True,
    )
    assert pickle.loads(pickle.dumps(s)) == s
    assert hash(s) == hash(pickle.loads(pickle.dumps(s)))


# --- gated start: a pid now, the program only after ``release`` ------------------------------

PROBE = (
    "import json, os, sys\n"
    "print(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ),"
    " 'fds': sorted(int(n) for n in os.listdir('/proc/self/fd'))}))\n"
)


def gated(argv: tuple[str, ...], **kw: object) -> ChildSpec:
    return spec(argv, own_group=True, gated=True, **kw)


def test_a_gated_child_runs_nothing_until_released(tmp_path: Path) -> None:
    ran = tmp_path / "ran"
    code = "import sys; open(sys.argv[1], 'w').close()"
    with started(SubprocessGateway(), gated(py(code, str(ran)), stdout=Stdio.DEVNULL)) as child:
        assert child.pid > 0 and child.poll() is None
        assert not ran.exists()
        child.release()
        assert child.wait(timeout=30) == 0
    assert ran.exists()


def test_a_gated_child_whose_caller_never_releases_ends_without_running(tmp_path: Path) -> None:
    ran = tmp_path / "ran"
    code = "import sys; open(sys.argv[1], 'w').close()"
    child = SubprocessGateway().start(gated(py(code, str(ran)), stdout=Stdio.DEVNULL))
    try:
        # What the death of the caller does to the gate: its write end closes unwritten.
        child._close_gate()  # type: ignore[attr-defined]
        assert child.wait(timeout=30) == 1
    finally:
        if child.poll() is None:
            child.signal_group(signal.SIGKILL)
            child.wait(timeout=10)
    assert not ran.exists()


def test_release_twice_is_harmless_and_release_on_an_ungated_child_is_a_no_op() -> None:
    with started(SubprocessGateway(), spec(py("print(1)"))) as plain:
        plain.release()
        assert output(plain) == b"1\n"
    with started(SubprocessGateway(), gated(py("print(2)"))) as child:
        child.release()
        child.release()
        assert output(child) == b"2\n"


def probe(env: dict[str, str], gate: bool) -> dict[str, object]:
    """What PROBE reports for one start (the probe is Python, so it applies its own locale
    coercion either way: the gated start must match the direct one, not the bare ``env``)."""
    s = spec(py(PROBE, "a b", "", "-x"), own_group=True, gated=gate, env=env, cwd="/")
    with started(SubprocessGateway(), s) as c:
        c.release()
        return json.loads(output(c))  # type: ignore[no-any-return]


def test_a_gated_child_sees_what_a_direct_one_would() -> None:
    env = {"PATH": "/usr/bin:/bin", "A": "x y"}
    seen, direct = probe(env, True), probe(env, False)
    assert seen["argv"] == ["a b", "", "-x"]
    assert seen == direct  # the same env and the same open descriptors


def test_a_gated_child_does_not_inherit_the_gates_ignored_signals() -> None:
    # Python ignores SIGPIPE and SIGXFSZ; the gate must put them back before the exec. A shell
    # shows the ignored-signal mask it got.
    def ignored(gate: bool) -> bytes:
        argv = ("/bin/sh", "-c", "grep SigIgn /proc/$$/status")
        with started(SubprocessGateway(), spec(argv, own_group=True, gated=gate, env={})) as c:
            c.release()
            return output(c)

    assert ignored(True) == ignored(False)


def test_a_gated_child_does_not_leak_the_gate_start_state_into_the_env() -> None:
    # A shell prints its environment without applying any locale coercion of its own.
    code = "/usr/bin/env"
    for env in ({}, {"LC_CTYPE": "en_US.UTF-8"}, {"LC_CTYPE": ""}):
        with started(SubprocessGateway(), gated((code,), env=env)) as c:
            c.release()
            lines = output(c).decode().splitlines()
        assert sorted(lines) == sorted(f"{k}={v}" for k, v in env.items())


def test_release_reports_a_program_that_cannot_be_executed(tmp_path: Path) -> None:
    missing = str(tmp_path / "nope")
    with started(SubprocessGateway(), gated((missing, "a"), stdout=Stdio.DEVNULL)) as child:
        with pytest.raises(OSError) as err:
            child.release()
        assert err.value.errno == 2 and err.value.filename == missing
        assert child.wait(timeout=30) == 127


def test_gated_must_be_a_bool_and_survives_pickling() -> None:
    with pytest.raises(ValueError, match="gated"):
        ChildSpec(("x",), stdin=Stdio.DEVNULL, stdout=Stdio.DEVNULL, stderr=Stdio.DEVNULL,
                  gated=1)  # type: ignore[arg-type]  # fmt: skip
    s = gated(("x",))
    assert pickle.loads(pickle.dumps(s)).gated is True
    assert s != spec(("x",), own_group=True)


def test_a_gated_child_holds_no_descriptor_but_the_standard_three() -> None:
    # Not Python: a Python program may hold descriptors of its own (3.12 keeps one open).
    argv = ("/bin/sh", "-c", "ls /proc/$$/fd")
    with started(SubprocessGateway(), spec(argv, own_group=True, gated=True, env={})) as c:
        c.release()
        assert output(c).split() == [b"0", b"1", b"2"]


def test_a_slow_exec_failure_after_the_release_bound_is_still_exit_127(
    tracker: Tracker, tmp_path: Path
) -> None:
    # The gate is stopped, so ``release`` cannot learn the exec result within its bound: it must
    # return, and keep the status pipe open so the later failure is reported by the gate (127),
    # not by a SIGPIPE (-13). Nothing here sleeps: the stop and continue are explicit.
    missing = str(tmp_path / "nope")
    child = tracker.gateway().start(gated((missing, "a"), stdout=Stdio.DEVNULL))
    os.kill(child.pid, signal.SIGSTOP)
    status_fd = child._status  # type: ignore[attr-defined]
    assert status_fd is not None
    child.release(0.05)  # returns although the exec result is not known
    os.kill(child.pid, signal.SIGCONT)
    assert child.wait(timeout=30) == 127
    assert child._status is None  # type: ignore[attr-defined]
    with pytest.raises(OSError):
        os.fstat(status_fd)  # the status read end was closed, not leaked


def test_a_gated_start_survives_a_closed_descriptor_0(tmp_path: Path) -> None:
    # With fd 0 closed, ``os.pipe`` hands out 0: the child-side ends must still reach the gate.
    ran = tmp_path / "ran"
    src = str(Path(__file__).resolve().parent.parent / "src")
    helper = (
        "import os, sys\n"
        f"sys.path.insert(0, {src!r})\n"
        "from gatectl.gateway import ChildSpec, Stdio, SubprocessGateway\n"
        "os.close(0)\n"
        "code = 'import sys; open(sys.argv[1], \"w\").close()'\n"
        "spec = ChildSpec((sys.executable, '-c', code, sys.argv[1]), stdin=Stdio.DEVNULL,\n"
        "                 stdout=Stdio.DEVNULL, stderr=Stdio.DEVNULL, own_group=True, gated=True)\n"
        "child = SubprocessGateway().start(spec)\n"
        "child.release()\n"
        "sys.exit(child.wait(timeout=60))\n"
    )
    done = subprocess.run(
        [PY, "-I", "-c", helper, str(ran)],
        capture_output=True,
        timeout=120,
        check=False,
        env={"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path)},
    )
    assert done.returncode == 0, done.stderr
    assert ran.exists()


@pytest.mark.parametrize("failing_call", [1, 2])
def test_a_failed_move_above_stdio_leaks_no_gate_pipe_end(
    monkeypatch: pytest.MonkeyPatch, failing_call: int
) -> None:
    import errno

    from gatectl import gateway

    real = gateway._move_above_stdio
    calls = 0

    def flaky(fd: int) -> int:
        nonlocal calls
        calls += 1
        if calls == failing_call:
            os.close(fd)  # as the real one does, whether or not the dup succeeds
            raise OSError(errno.EMFILE, "too many open files")
        return real(fd)

    monkeypatch.setattr(gateway, "_move_above_stdio", flaky)
    before = sorted(os.listdir("/proc/self/fd"))
    with pytest.raises(OSError) as info:
        SubprocessGateway().start(gated(py("pass")))
    assert info.value.errno == errno.EMFILE
    assert calls == failing_call
    assert sorted(os.listdir("/proc/self/fd")) == before
