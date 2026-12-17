"""Unit tests for ``quicksand run`` argument parsing and execution."""

from __future__ import annotations

import argparse
import asyncio
import io
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import BinaryIO, cast

import pytest
from quicksand.cli import _resolve_prog, main
from quicksand.cli.run import (
    _CLI_DEFAULT_TIMEOUT,
    _add_arguments,
    _cmd_async,
    _iter_piped_stdin,
    _normalize_command_args,
    _parse_env,
    _parse_forward,
    _resolve_network,
    _run_command,
    _run_interactive_shell,
    cmd,
)
from quicksand_core import (
    LAN,
    PUBLIC,
    Egress,
    ExecuteResult,
    Forward,
    Guest,
    Host,
    Ingress,
    NetworkPolicy,
    PullPolicy,
)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("8080:80", Forward(Host(8080), Guest(80))),
        ("0.0.0.0:8080:80", Forward(Host(8080, "0.0.0.0"), Guest(80))),
        ("8080:10.0.2.15:80", Forward(Host(8080), Guest(80, "10.0.2.15"))),
        ("0.0.0.0:8080:10.0.2.15:80", Forward(Host(8080, "0.0.0.0"), Guest(80, "10.0.2.15"))),
    ],
)
def test_parse_host_to_guest(spec, expected):
    assert _parse_forward(spec, guest_to_host=False) == expected


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("3128:8080", Forward(Guest(3128), Host(8080))),
        ("10.0.2.102:3128:8080", Forward(Guest(3128, "10.0.2.102"), Host(8080))),
        ("3128:localhost:8080", Forward(Guest(3128), Host(8080, "localhost"))),
        (
            "10.0.2.102:3128:localhost:8080",
            Forward(Guest(3128, "10.0.2.102"), Host(8080, "localhost")),
        ),
    ],
)
def test_parse_guest_to_host(spec, expected):
    assert _parse_forward(spec, guest_to_host=True) == expected


@pytest.mark.parametrize("spec", ["3128", "a:b", "1:2:3:4:5", "3128:0", "10.0.2.2:80:8080"])
def test_parse_guest_to_host_rejects(spec):
    with pytest.raises(ValueError):
        _parse_forward(spec, guest_to_host=True)


@pytest.mark.parametrize("spec", ["80", "localhost:8080:80", "8080:guest.local:80"])
def test_parse_host_to_guest_rejects(spec):
    with pytest.raises(ValueError):
        _parse_forward(spec, guest_to_host=False)


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["ubuntu"], NetworkPolicy.deny_all()),
        (["--egress", "deny_all", "ubuntu"], NetworkPolicy.deny_all()),
        (["--egress", "deny-all", "ubuntu"], NetworkPolicy.deny_all()),
        (["--egress", "DENY_ALL", "ubuntu"], NetworkPolicy.deny_all()),
        (["--egress", "deny_all", "--egress", "deny_all", "ubuntu"], NetworkPolicy.deny_all()),
        (["--no-network", "ubuntu"], False),
        (["--egress", "public", "ubuntu"], NetworkPolicy.public()),
        (["--egress", "lan", "ubuntu"], NetworkPolicy.lan()),
        (["--egress", "allow_all", "ubuntu"], NetworkPolicy.allow_all()),
        (["--egress", "allow-all", "ubuntu"], NetworkPolicy.allow_all()),
        (["--egress", "ALLOW_ALL", "ubuntu"], NetworkPolicy.allow_all()),
        (
            ["--egress", "public", "--egress", "lan", "ubuntu"],
            NetworkPolicy(Egress.allow(PUBLIC), Egress.allow(LAN)),
        ),
        (
            ["--egress", "PUBLIC", "--egress", "LAN", "ubuntu"],
            NetworkPolicy(Egress.allow(PUBLIC), Egress.allow(LAN)),
        ),
        (
            ["--egress", "pypi.org", "--egress", "*.pythonhosted.org", "ubuntu"],
            NetworkPolicy(Egress.allow("pypi.org"), Egress.allow("*.pythonhosted.org")),
        ),
        (
            ["--egress", "198.51.100.0/24", "--egress", "2001:db8::/32", "ubuntu"],
            NetworkPolicy(Egress.allow("198.51.100.0/24"), Egress.allow("2001:db8::/32")),
        ),
        (
            ["--egress", "pypi.org", "--egress", "198.51.100.0/24", "ubuntu"],
            NetworkPolicy(Egress.allow("pypi.org"), Egress.allow("198.51.100.0/24")),
        ),
        (
            ["--ingress", "127.0.0.1/32", "ubuntu"],
            NetworkPolicy(Ingress.allow("127.0.0.1/32"), Ingress.deny()),
        ),
        (
            ["--egress", "deny_all", "--ingress", "127.0.0.1/32", "ubuntu"],
            NetworkPolicy(Ingress.allow("127.0.0.1/32"), Ingress.deny()),
        ),
        (
            ["--ingress", "127.0.0.1", "--ingress", "10.0.0.0/8", "ubuntu"],
            NetworkPolicy(Ingress.allow("127.0.0.1/32", "10.0.0.0/8"), Ingress.deny()),
        ),
        (
            ["--egress", "public", "--ingress", "127.0.0.1/32", "ubuntu"],
            NetworkPolicy(Egress.allow(PUBLIC), Ingress.allow("127.0.0.1/32"), Ingress.deny()),
        ),
        (
            ["--egress", "allow_all", "--ingress", "127.0.0.1/32", "ubuntu"],
            NetworkPolicy(Egress.allow(PUBLIC, LAN), Ingress.allow("127.0.0.1/32"), Ingress.deny()),
        ),
    ],
)
def test_cli_run_network_flags(argv, expected):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(argv)
    assert (
        _resolve_network(
            no_network=args.no_network,
            egress=args.egress,
            ingress=args.ingress,
            has_port_forwards=bool(args.port or args.guest_port),
        )
        == expected
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["--no-network", "--egress", "deny_all", "ubuntu"],
        ["--no-network", "--egress", "public", "ubuntu"],
        ["--no-network", "--egress", "allow_all", "ubuntu"],
        ["--no-network", "--ingress", "127.0.0.1/32", "ubuntu"],
        ["--no-network", "-p", "8080:80", "ubuntu"],
        ["--no-network", "-g", "3128:8080", "ubuntu"],
    ],
)
def test_cli_run_no_network_rejects_conflicts(argv):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(argv)
    with pytest.raises(ValueError, match="--no-network cannot be combined"):
        _resolve_network(
            no_network=args.no_network,
            egress=args.egress,
            ingress=args.ingress,
            has_port_forwards=bool(args.port or args.guest_port),
        )


@pytest.mark.parametrize(
    ("kwargs",),
    [
        ({"egress": ["deny_all", "public"]},),
        ({"egress": ["deny-all", "public"]},),
        ({"egress": ["public", "deny_all"]},),
        ({"egress": ["deny_all", "allow_all"]},),
        ({"egress": ["deny_all", "allow-all"]},),
        ({"egress": ["deny_all", "pypi.org"]},),
        ({"egress": ["public+lan"]},),
        ({"egress": ["https://pypi.org"]},),
        ({"egress": [""]},),
        ({"ingress": ["public"]},),
        ({"ingress": ["not-a-cidr"]},),
    ],
)
def test_cli_run_rejects_invalid_egress_or_ingress(kwargs):
    with pytest.raises(ValueError):
        _resolve_network(**kwargs)


@pytest.mark.parametrize("legacy", ["none", "internal", "public", "mounts_only", "full"])
def test_cli_run_rejects_removed_network_flag(legacy):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    with pytest.raises(SystemExit):
        parser.parse_args(["--network", legacy, "ubuntu"])


@pytest.mark.parametrize(
    ("argv0", "expected"),
    [
        ("/usr/local/bin/quick-sandbox", "quick-sandbox"),
        ("quick-sandbox.exe", "quick-sandbox"),
        ("/usr/local/bin/quicksand", "quicksand"),
        ("python", "quicksand"),
    ],
)
def test_resolve_prog(monkeypatch, argv0, expected):
    monkeypatch.setattr(sys, "argv", [argv0])
    assert _resolve_prog() == expected


def test_quick_sandbox_script_entrypoint_defined():
    pyproject = Path(__file__).parents[2] / "packages" / "quicksand" / "pyproject.toml"
    scripts = tomllib.loads(pyproject.read_text())["project"]["scripts"]
    assert scripts["quick-sandbox"] == "quicksand.cli:main"
    assert scripts["quicksand"] == "quicksand.cli:main"


@pytest.mark.parametrize(
    ("argv", "expected_image", "expected_cmd", "expected_env", "expected_wd", "expected_user"),
    [
        (["alpine:3.23"], "alpine:3.23", [], None, None, None),
        (
            ["python:3.12-slim", "python3", "-c", "print('hi')"],
            "python:3.12-slim",
            ["python3", "-c", "print('hi')"],
            None,
            None,
            None,
        ),
        (
            ["-e", "FOO=bar", "-w", "/work", "-u", "1000:1000", "alpine", "ls", "-la", "-v"],
            "alpine",
            ["ls", "-la", "-v"],
            ["FOO=bar"],
            "/work",
            "1000:1000",
        ),
        (
            ["alpine", "--", "echo", "--memory", "1G"],
            "alpine",
            ["echo", "--memory", "1G"],
            None,
            None,
            None,
        ),
    ],
)
def test_cli_run_parses_command_and_docker_flags(
    argv, expected_image, expected_cmd, expected_env, expected_wd, expected_user
):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(argv)
    assert args.image == expected_image
    assert _normalize_command_args(args.command_args) == expected_cmd
    assert args.env == expected_env
    assert args.workdir == expected_wd
    assert args.user == expected_user


def test_cli_main_dispatches_run_with_trailing_command(monkeypatch):
    """Ensure trailing command args do not clobber subparser dest='command'."""
    captured: dict[str, object] = {}

    def fake_cmd(args):
        captured["image"] = args.image
        captured["command_args"] = _normalize_command_args(args.command_args)
        return 42

    monkeypatch.setattr("quicksand.cli.run.cmd", fake_cmd)
    rc = main(["run", "-e", "A=1", "alpine:3.23", "echo", "-n", "hi"])
    assert rc == 42
    assert captured == {"image": "alpine:3.23", "command_args": ["echo", "-n", "hi"]}


def test_parse_env():
    host = {"HOST_KEY": "from-host", "EMPTY": ""}
    assert _parse_env(None, host) is None
    assert _parse_env(["A=1", "B=x=y", "HOST_KEY", "MISSING"], host) == {
        "A": "1",
        "B": "x=y",
        "HOST_KEY": "from-host",
    }
    assert _parse_env(["MISSING"], host) is None
    assert _parse_env(["EMPTY"], host) == {"EMPTY": ""}
    with pytest.raises(ValueError, match="empty variable name"):
        _parse_env(["=val"], host)
    with pytest.raises(ValueError, match="empty variable name"):
        _parse_env([""], host)


@pytest.mark.parametrize(
    ("options", "image", "policy"),
    [
        ([], "python:3.12-slim", PullPolicy.Missing),
        (["--pull=always"], "ubuntu", PullPolicy.Always),
        (["--pull", "never"], "./my-snap", PullPolicy.Never),
    ],
)
def test_cmd_async_one_shot_execution_streams_output_and_exit_code(
    monkeypatch, capsys, options, image, policy
):
    calls: list[dict[str, object]] = []

    class FakeSandbox:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.started = False
            self.stopped = False
            self.saved: str | None = None

        async def start(self):
            self.started = True

        async def execute(
            self,
            command,
            *,
            timeout=None,
            cwd=None,
            user=None,
            env=None,
            stdin=None,
            on_stdout=None,
            on_stderr=None,
            capture_output=True,
        ):
            stdin_bytes = b""
            if stdin is not None:
                chunks = [chunk async for chunk in stdin]
                stdin_bytes = b"".join(chunks)
            calls.append(
                {
                    "command": command,
                    "timeout": timeout,
                    "cwd": cwd,
                    "user": user,
                    "env": env,
                    "stdin": stdin_bytes,
                }
            )
            if on_stdout:
                on_stdout("hello out\n")
            if on_stderr:
                on_stderr("warn err\n")
            return ExecuteResult(stdout="hello out\n", stderr="warn err\n", exit_code=7)

        async def save(self, name):
            self.saved = name

        async def stop(self):
            self.stopped = True

    created: list[FakeSandbox] = []

    def make_sandbox(**kwargs):
        sb = FakeSandbox(**kwargs)
        created.append(sb)
        return sb

    monkeypatch.setattr("quicksand_core.Sandbox", make_sandbox)
    fake_stdin = SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(b"piped-data"))
    monkeypatch.setattr(sys, "stdin", fake_stdin)

    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(
        [
            "-e",
            "FOO=bar",
            "-w",
            "/work",
            "-u",
            "agent",
            "-o",
            "snap",
            *options,
            image,
            "python3",
            "-c",
            "print(1)",
        ]
    )

    rc = asyncio.run(_cmd_async(args))
    captured = capsys.readouterr()

    assert rc == 7
    assert captured.out == "hello out\n"
    assert captured.err.startswith("warn err\n")
    assert captured.err.count("warn err\n") == 1
    assert "Saved: snap" in captured.err
    assert calls == [
        {
            "command": ["python3", "-c", "print(1)"],
            "timeout": _CLI_DEFAULT_TIMEOUT,
            "cwd": "/work",
            "user": "agent",
            "env": {"FOO": "bar"},
            "stdin": b"piped-data",
        }
    ]
    assert created[0].started and created[0].stopped and created[0].saved == "snap"
    assert created[0].kwargs["image"] == image
    assert created[0].kwargs["pull"] is policy


def test_run_never_reports_missing_image_without_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("QUICKSAND_HOME", str(tmp_path))
    assert main(["run", "--pull=never", "--arch", "amd64", "ubuntu:24.04", "true"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "pull=never" in captured.err
    assert "quicksand pull ubuntu:24.04 --arch amd64" in captured.err
    assert "Traceback" not in captured.err


def test_cmd_async_one_shot_shows_unstreamed_agent_error(monkeypatch, capsys):
    class FakeSandbox:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            pass

        async def execute(self, command, **kwargs):
            return ExecuteResult(stdout="", stderr="executable not found", exit_code=-1)

        async def stop(self):
            pass

    monkeypatch.setattr("quicksand_core.Sandbox", FakeSandbox)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))

    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["alpine:3.23", "nonexistent"])

    rc = asyncio.run(_cmd_async(args))
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.out == ""
    assert captured.err == "executable not found\n"


def test_iter_piped_stdin_cancels_cleanly_on_blocked_stream():
    """Cancelling stdin iteration must not block when the underlying pipe stays open."""
    import threading

    gate = threading.Event()

    class BlockingStream:
        def __init__(self):
            self.calls = 0

        def read1(self, size):
            self.calls += 1
            if self.calls == 1:
                return b"first"
            gate.wait(timeout=5.0)
            return b""

    async def _run():
        ait = _iter_piped_stdin(cast(BinaryIO, BlockingStream()))
        first = await anext(ait)
        assert first == b"first"
        await ait.aclose()

    try:
        asyncio.run(asyncio.wait_for(_run(), timeout=1.0))
    finally:
        gate.set()


def test_interactive_shell_does_not_duplicate_streamed_stderr(monkeypatch, capsys):
    inputs = iter(["badcmd", "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

    class FakeSandbox:
        async def execute(
            self,
            command,
            *,
            timeout=None,
            cwd=None,
            user=None,
            env=None,
            on_stdout=None,
            on_stderr=None,
            capture_output=True,
        ):
            assert timeout == 120.0
            assert cwd == "/work"
            assert user == "agent"
            assert env == {"X": "1"}
            if on_stderr:
                on_stderr("boom\n")
            return ExecuteResult(stdout="", stderr="boom\n", exit_code=1)

    asyncio.run(
        _run_interactive_shell(
            FakeSandbox(), cwd="/work", user="agent", env={"X": "1"}, timeout=120.0
        )
    )
    captured = capsys.readouterr()
    assert captured.err == "boom\n"


@pytest.mark.parametrize("bad_timeout", ["0", "-5", "nan", "inf", "1e20"])
def test_cmd_async_rejects_invalid_timeout(bad_timeout, capsys):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["--timeout", bad_timeout, "alpine:3.23", "true"])
    rc = asyncio.run(_cmd_async(args))
    assert rc == 1
    assert "Invalid --timeout value" in capsys.readouterr().err


def test_cmd_async_passes_custom_timeout(monkeypatch):
    seen_timeout: list[float | None] = []

    class FakeSandbox:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            pass

        async def execute(self, command, *, timeout=None, **kwargs):
            seen_timeout.append(timeout)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        async def stop(self):
            pass

    monkeypatch.setattr("quicksand_core.Sandbox", FakeSandbox)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))

    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["--timeout", "600", "alpine:3.23", "true"])
    assert asyncio.run(_cmd_async(args)) == 0
    assert seen_timeout == [600.0]


def test_run_command_uses_empty_stdin_when_agent_supports_stdin():
    seen: list[object] = []

    class FakeSandbox:
        def __init__(self, supports_stdin: bool):
            self._agent_client = SimpleNamespace(supports_stdin=supports_stdin)

        async def execute(self, command, *, stdin=None, **kwargs):
            seen.append(stdin)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

    asyncio.run(_run_command(FakeSandbox(True), ["printf", "abc"], stdin=None))
    asyncio.run(_run_command(FakeSandbox(False), ["printf", "abc"], stdin=None))
    assert seen == [b"", None]


def test_cmd_handles_keyboard_interrupt_and_returns_130(monkeypatch, capsys):
    def raise_interrupt(_coro):
        _coro.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(asyncio, "run", raise_interrupt)
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["alpine:3.23", "sleep", "10"])

    rc = cmd(args)
    assert rc == 130
    assert "Interrupted." in capsys.readouterr().err


def test_iter_piped_stdin_open_pipe_exits_cleanly_without_abort():
    """Leaving stdin pipe open after closing _iter_piped_stdin must not abort CPython."""
    import os
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import asyncio, sys\n"
        "from quicksand.cli.run import _piped_stdin\n"
        "async def main():\n"
        "    ait = _piped_stdin()\n"
        "    assert ait is not None\n"
        "    first = await anext(ait)\n"
        "    assert first == b'hi\\n', first\n"
        "    await ait.aclose()\n"
        "asyncio.run(main())\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None
    try:
        proc.stdin.write(b"hi\n")
        proc.stdin.flush()
        # Keep proc.stdin open (no EOF!) while child shuts down.
        rc = proc.wait(timeout=5.0)
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        assert rc == 0, f"expected rc=0, got {rc}; stderr={stderr!r}"
    finally:
        proc.stdin.close()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()


def test_parser_preserves_post_image_options_without_command():
    parser = argparse.ArgumentParser()
    _add_arguments(parser)

    args = parser.parse_args(["ubuntu:24.04", "--egress", "public"])
    assert args.image == "ubuntu:24.04"
    assert args.egress == ["public"]
    assert args.command_args == []

    args2 = parser.parse_args(["-p", "8080:80", "ubuntu:24.04", "--ingress", "127.0.0.1/32"])
    assert args2.image == "ubuntu:24.04"
    assert args2.port == ["8080:80"]
    assert args2.ingress == ["127.0.0.1/32"]
    assert args2.command_args == []

    args3 = parser.parse_args(["-e", "A=1", "alpine:3.23", "-e", "B=2"])
    assert args3.image == "alpine:3.23"
    assert args3.env == ["A=1", "B=2"]
    assert args3.command_args == []


@pytest.mark.parametrize(
    "argv",
    [
        ["ubuntu:24.04", "--egress", "public", "echo", "hi"],
        ["alpine:3.23", "-e", "A=1", "env"],
        ["alpine:3.23", "--unknown-flag"],
        ["--", "alpine:3.23", "--memory=128M"],
    ],
)
def test_parser_rejects_option_after_image_without_separator(argv, capsys):
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(argv)
    assert exc.value.code == 2
    assert "must appear before IMAGE" in capsys.readouterr().err


def test_parser_allows_dash_command_after_double_dash():
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["alpine:3.23", "--", "-weird-cmd", "--flag"])
    assert args.image == "alpine:3.23"
    assert args.command_args == ["-weird-cmd", "--flag"]

    args2 = parser.parse_args(["alpine:3.23", "--", "--", "-weird"])
    assert args2.command_args == ["--", "-weird"]


def test_run_command_writes_utf8_bytes_to_buffer_without_crlf_or_locale_error(monkeypatch):
    buf = io.BytesIO()

    class Cp1252TextWrapper:
        buffer = buf

        def write(self, _text: str) -> int:
            raise AssertionError("should write UTF-8 bytes directly to .buffer")

        def flush(self) -> None:
            pass

    monkeypatch.setattr(sys, "stdout", Cp1252TextWrapper())

    class FakeSandbox:
        async def execute(self, command, *, on_stdout=None, **kwargs):
            if on_stdout:
                on_stdout("ok ✓\nline2")
            return ExecuteResult(stdout="ok ✓\nline2", stderr="", exit_code=0)

    rc = asyncio.run(_run_command(FakeSandbox(), ["echo"], stdin=None))
    assert rc == 0
    assert buf.getvalue() == "ok ✓\nline2".encode()


def test_run_command_legacy_agent_skips_devnull_but_passes_real_pipe(monkeypatch):
    import os

    seen_stdin: list[object] = []

    class LegacySandbox:
        _agent_client = SimpleNamespace(supports_stdin=False)

        async def execute(self, command, *, stdin=None, **kwargs):
            seen_stdin.append(stdin)
            if stdin is not None and hasattr(stdin, "aclose"):
                await stdin.aclose()
            return ExecuteResult(stdout="", stderr="", exit_code=0)

    # 1. /dev/null stdin (CI, subprocess.DEVNULL) -> stdin=None so legacy agent runs
    with open(os.devnull, "rb") as devnull_bin:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False, buffer=devnull_bin))
        rc = asyncio.run(_run_command(LegacySandbox(), ["echo", "hi"]))
        assert rc == 0
    assert seen_stdin == [None]

    # 2. Real piped stdin (including Windows-like FIFO stat with st_dev=0, st_ino=0)
    #    -> async iterator passed through so core reports STDIN_UNSUPPORTED
    seen_stdin.clear()
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, b"payload")
        os.close(w_fd)
        w_fd = -1
        with os.fdopen(r_fd, "rb") as pipe_reader:
            r_fd = -1
            orig_fstat = os.fstat
            pipe_fd = pipe_reader.fileno()
            real_pipe_mode = orig_fstat(pipe_fd).st_mode

            def fake_windows_fstat(fd):
                if fd == pipe_fd:
                    return os.stat_result((real_pipe_mode, 0, 0, 0, 0, 0, 0, 0, 0, 0))
                st = orig_fstat(fd)
                return os.stat_result((st.st_mode, 0, 0, 0, 0, 0, 0, 0, 0, 0))

            monkeypatch.setattr(os, "fstat", fake_windows_fstat)
            monkeypatch.setattr(
                sys, "stdin", SimpleNamespace(isatty=lambda: False, buffer=pipe_reader)
            )
            rc = asyncio.run(_run_command(LegacySandbox(), ["cat"]))
            assert rc == 0
            assert seen_stdin[0] is not None
    finally:
        if r_fd >= 0:
            os.close(r_fd)
        if w_fd >= 0:
            os.close(w_fd)


def test_interactive_shell_does_not_force_stdin_mode_so_background_jobs_persist(monkeypatch):
    inputs = iter(["python3 -m http.server &", "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

    seen_stdin: list[object] = []

    class ModernSandbox:
        _agent_client = SimpleNamespace(supports_stdin=True)

        async def execute(self, command, *, stdin=None, **kwargs):
            seen_stdin.append(stdin)
            return ExecuteResult(stdout="", stderr="", exit_code=0)

    asyncio.run(_run_interactive_shell(ModernSandbox()))
    assert seen_stdin == [None]


def test_interactive_broken_pipe_still_stops_sandbox(monkeypatch):
    stopped = False
    writes = 0

    class FailingAfterFirstPrintStdout:
        def write(self, _text: str) -> int:
            nonlocal writes
            writes += 1
            if writes > 2:
                raise BrokenPipeError
            return len(_text)

        def flush(self) -> None:
            pass

    class FakeSandbox:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            pass

        async def stop(self):
            nonlocal stopped
            stopped = True

    monkeypatch.setattr("quicksand_core.Sandbox", FakeSandbox)
    monkeypatch.setattr(sys, "stdout", FailingAfterFirstPrintStdout())

    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["alpine:3.23"])
    assert cmd(args) == 141
    assert stopped


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM cleanup test")
def test_sigterm_stops_sandbox_and_returns_143():
    import os
    import select
    import signal
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import argparse, asyncio, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def execute(self, command, **kw):\n"
        "        sys.stdout.write('READY\\n')\n"
        "        sys.stdout.flush()\n"
        "        await asyncio.sleep(30)\n"
        "    async def stop(self):\n"
        "        sys.stderr.write('STOPPED\\n')\n"
        "        sys.stderr.flush()\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'sleep', '30'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        ready, _, _ = select.select([proc.stdout], [], [], 5.0)
        assert ready, "timed out waiting for child READY"
        assert proc.stdout.readline() == b"READY\n"
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5.0)
        err = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 143, f"expected 143, got {rc}; stderr={err!r}"
        assert "STOPPED\n" in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM prompt test")
def test_sigterm_at_interactive_prompt_stops_sandbox_and_returns_143():
    import os
    import select
    import signal
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import argparse, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def stop(self):\n"
        "        sys.stderr.write('STOPPED\\n')\n"
        "        sys.stderr.flush()\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        out = b""
        while b"$ " not in out:
            ready, _, _ = select.select([proc.stdout], [], [], 5.0)
            assert ready, f"timed out waiting for prompt; got {out!r}"
            chunk = os.read(proc.stdout.fileno(), 256)
            assert chunk, f"EOF before prompt; got {out!r}"
            out += chunk
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5.0)
        err = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 143, f"expected 143, got {rc}; stderr={err!r}"
        assert "STOPPED\n" in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGPIPE stderr test")
def test_broken_stderr_returns_141_without_silencing_stdout():
    import os
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import argparse, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def stop(self): pass\n"
        "    async def execute(self, command, *, on_stdout=None, on_stderr=None, **kw):\n"
        "        if on_stdout:\n"
        "            on_stdout('OUT_OK\\n')\n"
        "        for i in range(100000):\n"
        "            if on_stderr:\n"
        "                on_stderr(f'err {i}\\n')\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'cmd'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        assert proc.stdout.readline() == b"OUT_OK\n"
        proc.stderr.close()
        rc = proc.wait(timeout=5.0)
        assert rc == 141, f"expected 141, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX full-pipe signal test")
@pytest.mark.parametrize(
    ("sig_name", "expected_rc"),
    [("SIGTERM", 143), ("SIGINT", 130)],
)
def test_signal_while_blocked_on_full_stdout_pipe_stops_sandbox_and_exits(
    sig_name: str, expected_rc: int
):
    import os
    import select
    import signal
    import subprocess
    import time

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    # Stream sub-8 KiB chunks (matching guest-agent streaming) so BufferedWriter
    # holds buffered bytes when the flush blocks on the full pipe.
    script = (
        "import argparse, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def execute(self, command, *, on_stdout=None, **kw):\n"
        "        sys.stderr.write('BLOCKING\\n')\n"
        "        sys.stderr.flush()\n"
        "        if on_stdout:\n"
        "            for _ in range(1024):\n"
        "                on_stdout('x' * 4096)\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "    async def stop(self):\n"
        "        sys.stderr.write('STOPPED\\n')\n"
        "        sys.stderr.flush()\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'cmd'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        ready, _, _ = select.select([proc.stderr], [], [], 5.0)
        assert ready, "timed out waiting for child BLOCKING"
        assert proc.stderr.readline() == b"BLOCKING\n"
        # Give child a moment to block inside the pipe write without draining stdout.
        time.sleep(0.15)
        proc.send_signal(getattr(signal, sig_name))
        rc = proc.wait(timeout=5.0)
        err = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == expected_rc, f"expected {expected_rc}, got {rc}; stderr={err!r}"
        assert "STOPPED\n" in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX full stderr status pipe test")
def test_sigterm_while_blocked_on_full_stderr_save_status_runs_stop():
    import os
    import select
    import signal
    import subprocess
    import time

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    # Fill stderr before the one-shot command finishes so "Saving as: ..." blocks.
    script = (
        "import argparse, os, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def execute(self, command, **kw):\n"
        "        os.set_blocking(2, False)\n"
        "        try:\n"
        "            while True:\n"
        "                os.write(2, b'e' * 4096)\n"
        "        except BlockingIOError:\n"
        "            pass\n"
        "        os.set_blocking(2, True)\n"
        "        sys.stdout.write('READY\\n')\n"
        "        sys.stdout.flush()\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "    async def save(self, path): pass\n"
        "    async def stop(self):\n"
        "        sys.stdout.write('STOPPED\\n')\n"
        "        sys.stdout.flush()\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['-o', 'out.qs', 'alpine:3.23', 'cmd'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        ready, _, _ = select.select([proc.stdout], [], [], 5.0)
        assert ready, "timed out waiting for child READY"
        assert proc.stdout.readline() == b"READY\n"
        time.sleep(0.15)
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5.0)
        out = proc.stdout.read().decode("utf-8", errors="replace")
        assert rc == 143, f"expected 143, got {rc}; stdout={out!r}"
        assert "STOPPED\n" in out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()


def test_run_command_broken_pipe_exits_quietly_and_stops_sandbox(monkeypatch, capsys):
    stopped = False

    class BrokenStdout:
        def write(self, _text: str) -> int:
            raise BrokenPipeError

        def flush(self) -> None:
            pass

    class FakeSandbox:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            pass

        async def execute(self, command, *, on_stdout=None, **kwargs):
            if on_stdout:
                on_stdout("line 0\n")
            return ExecuteResult(stdout="", stderr="", exit_code=0)

        async def stop(self):
            nonlocal stopped
            stopped = True

    monkeypatch.setattr("quicksand_core.Sandbox", FakeSandbox)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(sys, "stdout", BrokenStdout())

    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    args = parser.parse_args(["alpine:3.23", "seq", "100000"])
    rc = cmd(args)
    assert rc == 141
    assert stopped
    assert capsys.readouterr().err == ""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGPIPE pipeline test")
def test_run_command_broken_pipe_subprocess_has_no_traceback():
    import os
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import argparse, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def stop(self): pass\n"
        "    async def execute(self, command, *, on_stdout=None, **kw):\n"
        "        for i in range(100000):\n"
        "            if on_stdout:\n"
        "                on_stdout(f'line {i}\\n')\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'seq', '100000'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        first_line = proc.stdout.readline()
        assert first_line == b"line 0\n"
        # Close downstream reader early, just like `| head -1`.
        proc.stdout.close()
        rc = proc.wait(timeout=5.0)
        err = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 141, f"expected 141, got {rc}; stderr={err!r}"
        assert err == "", f"expected clean stderr on broken pipe, got {err!r}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()


@pytest.mark.parametrize("stream_error", [False, True])
def test_run_command_prints_transport_error_after_streamed_stderr(capsys, stream_error):
    class FailingTransportSandbox:
        async def execute(self, command, *, on_stderr=None, **kwargs):
            if on_stderr:
                on_stderr("partial warning\n" if stream_error else "partial warning")
                if stream_error:
                    on_stderr("agent connection reset")
            return ExecuteResult(stdout="", stderr="agent connection reset", exit_code=-1)

    rc = asyncio.run(_run_command(FailingTransportSandbox(), ["run"], stdin=None))
    assert rc == 1
    assert capsys.readouterr().err == "partial warning\nagent connection reset\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGINT signal test")
def test_interactive_prompt_sigint_recovers_under_asyncio_run():
    import os
    import select
    import signal
    import subprocess
    import time

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import asyncio\n"
        "from quicksand.cli.run import _run_interactive_shell\n"
        "from quicksand_core._types import ExecuteResult\n"
        "class FakeSB:\n"
        "    async def execute(self, cmd, *, on_stdout=None, **kw):\n"
        "        if on_stdout:\n"
        "            on_stdout(f'RAN:{cmd}\\n')\n"
        "        return ExecuteResult(stdout=f'RAN:{cmd}\\n', stderr='', exit_code=0)\n"
        "asyncio.run(_run_interactive_shell(FakeSB()))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    try:
        # Wait until the child has printed the first `$ ` prompt and blocked on input().
        ready, _, _ = select.select([proc.stdout], [], [], 5.0)
        assert ready, "timed out waiting for interactive prompt"
        prefix = os.read(proc.stdout.fileno(), 64)
        assert b"$ " in prefix
        proc.send_signal(signal.SIGINT)
        # Wait for the post-^C prompt before feeding the next command.
        deadline = time.monotonic() + 5.0
        post_sigint = b""
        while b"^C" not in post_sigint and time.monotonic() < deadline:
            ready, _, _ = select.select([proc.stdout], [], [], 0.5)
            if ready:
                chunk = os.read(proc.stdout.fileno(), 256)
                if not chunk:
                    break
                post_sigint += chunk
        assert b"^C" in post_sigint, f"expected ^C after SIGINT, got {post_sigint!r}"
        proc.stdin.write(b"echo ok\nexit\n")
        proc.stdin.flush()
        out, err = proc.communicate(timeout=5.0)
        assert proc.returncode == 0, f"rc={proc.returncode}, out={out!r}, err={err!r}"
        assert b"RAN:echo ok\n" in out
        assert err == b""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_NONBLOCK pipe test")
def test_iter_piped_stdin_handles_nonblocking_pipe():
    import os
    import threading
    import time

    r_fd, w_fd = os.pipe()
    os.set_blocking(r_fd, False)

    def _delayed_writer() -> None:
        time.sleep(0.05)
        os.write(w_fd, b"hello\n")
        os.close(w_fd)

    writer = threading.Thread(target=_delayed_writer, daemon=True)
    writer.start()

    async def _collect() -> list[bytes]:
        with os.fdopen(r_fd, "rb", buffering=0) as reader:
            return [chunk async for chunk in _iter_piped_stdin(reader)]

    chunks = asyncio.run(asyncio.wait_for(_collect(), timeout=3.0))
    writer.join(timeout=1.0)
    assert b"".join(chunks) == b"hello\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM transition test")
def test_sigterm_right_before_execute_returns_exits_143_without_blocking():
    import os
    import subprocess

    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import argparse, os, signal, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def execute(self, command, **kw):\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "    async def stop(self):\n"
        "        sys.stderr.write('STOPPED\\n')\n"
        "        sys.stderr.flush()\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23'])))\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stderr is not None
    try:
        # Feed one command and keep stdin open (do NOT close stdin or send exit).
        proc.stdin.write(b"first\n")
        proc.stdin.flush()
        rc = proc.wait(timeout=5.0)
        err = proc.stderr.read().decode("utf-8", errors="replace")
        assert rc == 143, f"expected 143, got {rc}; stderr={err!r}"
        assert "STOPPED\n" in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        if proc.stdout:
            proc.stdout.close()
        proc.stderr.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signal/pipe teardown tests")
def test_round4_sigterm_stopping_banner_late_sigterm_full_stderr_and_broken_banners(monkeypatch):
    import os
    import subprocess
    import time

    # 1. Broken pipe on startup banner exits 141 without calling start().
    started = False
    stopped = False

    class BrokenStdout:
        def write(self, _text: str) -> int:
            raise BrokenPipeError

        def flush(self) -> None:
            pass

    class NoBootSandbox:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            nonlocal started
            started = True

        async def stop(self):
            nonlocal stopped
            stopped = True

    monkeypatch.setattr("quicksand_core.Sandbox", NoBootSandbox)
    monkeypatch.setattr(sys, "stdout", BrokenStdout())
    parser = argparse.ArgumentParser()
    _add_arguments(parser)
    assert cmd(parser.parse_args(["alpine:3.23"])) == 141
    assert not started
    assert not stopped

    # 2. Broken pipe on welcome banner skips interactive shell and still stops sandbox.
    shell_entered = False
    writes = 0
    started = False
    stopped = False

    class FailOnWelcomeStdout:
        def write(self, _text: str) -> int:
            nonlocal writes
            writes += 1
            if writes >= 2:
                raise BrokenPipeError
            return len(_text)

        def flush(self) -> None:
            pass

    async def _fail_if_shell_entered(*_a, **_kw):
        nonlocal shell_entered
        shell_entered = True
        return True

    monkeypatch.setattr(sys, "stdout", FailOnWelcomeStdout())
    monkeypatch.setattr("quicksand.cli.run._run_interactive_shell", _fail_if_shell_entered)
    assert cmd(parser.parse_args(["alpine:3.23"])) == 141
    assert started
    assert stopped
    assert not shell_entered

    # 3. SIGTERM during "Stopping sandbox..." banner still invokes sb.stop() and returns 143.
    repo_root = Path(__file__).parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script_banner = (
        "import argparse, os, signal, sys\n"
        "from quicksand.cli import run as cli_run\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def stop(self):\n"
        "        sys.stderr.write('STOPPED_OK\\n')\n"
        "        sys.stderr.flush()\n"
        "orig_write = cli_run._write_output\n"
        "def hook_write(stream, text, *, sigterm=None):\n"
        "    if 'Stopping sandbox' in text and sigterm is not None:\n"
        "        sigterm.in_blocking_io = True\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "    return orig_write(stream, text, sigterm=sigterm)\n"
        "cli_run._write_output = hook_write\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "cli_run._add_arguments(p)\n"
        "sys.exit(cli_run.cmd(p.parse_args(['alpine:3.23'])))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script_banner],
        input=b"exit\n",
        capture_output=True,
        env=env,
        timeout=5.0,
    )
    assert proc.returncode == 143, f"rc={proc.returncode}, err={proc.stderr!r}"
    assert b"STOPPED_OK\n" in proc.stderr

    # 4. Late SIGTERM right before one-shot command finishes returns 143 (not 0).
    script_late = (
        "import argparse, os, signal, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "from quicksand_core._types import ExecuteResult\n"
        "import quicksand_core\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self): pass\n"
        "    async def execute(self, command, **kw):\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "        return ExecuteResult(stdout='', stderr='', exit_code=0)\n"
        "    async def stop(self): pass\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'true'])))\n"
    )
    proc2 = subprocess.run(
        [sys.executable, "-c", script_late],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        timeout=5.0,
    )
    assert proc2.returncode == 143, f"expected 143, got {proc2.returncode}"

    # 5. Ctrl+C with a completely full stderr pipe does not hang printing 'Interrupted.'.
    script_full_stderr = (
        "import argparse, os, signal, sys\n"
        "from quicksand.cli.run import _add_arguments, cmd\n"
        "import quicksand_core\n"
        "os.set_blocking(2, False)\n"
        "try:\n"
        "    while True:\n"
        "        os.write(2, b'X' * 4096)\n"
        "except BlockingIOError:\n"
        "    pass\n"
        "os.set_blocking(2, True)\n"
        "class FakeSB:\n"
        "    def __init__(self, **kw): pass\n"
        "    async def start(self):\n"
        "        raise KeyboardInterrupt\n"
        "    async def stop(self): pass\n"
        "quicksand_core.Sandbox = FakeSB\n"
        "p = argparse.ArgumentParser()\n"
        "_add_arguments(p)\n"
        "sys.exit(cmd(p.parse_args(['alpine:3.23', 'true'])))\n"
    )
    proc3 = subprocess.Popen(
        [sys.executable, "-c", script_full_stderr],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        t0 = time.monotonic()
        rc3 = proc3.wait(timeout=5.0)
        assert rc3 == 130
        assert time.monotonic() - t0 < 3.0
    finally:
        if proc3.poll() is None:
            proc3.kill()
            proc3.wait()
        if proc3.stdout:
            proc3.stdout.close()
        if proc3.stderr:
            proc3.stderr.close()


def test_write_best_effort_skips_redirected_windows_stderr(monkeypatch):
    from typing import Any, cast

    from quicksand.cli.run import _write_best_effort

    wrote = False

    class _RedirectedWinStderr:
        def isatty(self) -> bool:
            return False

        def write(self, _text: str) -> int:
            nonlocal wrote
            wrote = True
            return len(_text)

        def flush(self) -> None:
            pass

    fake_err = _RedirectedWinStderr()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "__stderr__", fake_err)
    _write_best_effort("\nInterrupted.\n", cast(Any, fake_err))
    assert not wrote


def test_win_pipe_writer_unblocks_on_interrupt_and_exits_cleanly_with_logging():
    """Windows pipe writer avoids BufferedWriter lock so logging & interpreter exit cleanly."""
    import os
    import subprocess
    import time
    from pathlib import Path

    from quicksand.cli import run as cli_run

    # 1. Normal FIFO writes over a real OS pipe preserve UTF-8 output.
    r_fd, w_fd = os.pipe()
    writer = cli_run._WinPipeWriter()
    w_stream = os.fdopen(w_fd, "w", encoding="utf-8")
    try:
        writer.write(w_stream, "hello ")
        writer.write(w_stream, "world\n")
        w_stream.close()
        received = os.read(r_fd, 64)
        assert received == b"hello world\n"
    finally:
        writer._queue.put(None)
        if not w_stream.closed:
            w_stream.close()
        os.close(r_fd)

    # 2. Subprocess with logging.basicConfig() and a full undrained stderr pipe catches
    #    interrupt, logs during teardown, and exits 130 without hanging or _enter_buffered_busy.
    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import logging, sys, threading, time\n"
        "from quicksand.cli import run as cli_run\n"
        "sys.platform = 'win32'\n"
        "logging.basicConfig(level=logging.INFO, stream=sys.stderr)\n"
        "sigterm = cli_run._SigtermState()\n"
        "def _trigger():\n"
        "    time.sleep(0.15)\n"
        "    sigterm.terminated = True\n"
        "threading.Thread(target=_trigger, daemon=True).start()\n"
        "try:\n"
        "    cli_run._write_output(sys.stderr, 'X' * (2 * 1024 * 1024), sigterm=sigterm)\n"
        "except cli_run._TerminatedError:\n"
        "    logging.warning('teardown after stall')\n"
        "    sys.exit(130)\n"
        "sys.exit(1)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        t0 = time.monotonic()
        rc = proc.wait(timeout=5.0)
        assert rc == 130, f"expected clean exit 130, got {rc}"
        assert time.monotonic() - t0 < 3.0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    # 3. Merged 2>&1 pipe: stdout stalls on full pipe, stderr shares the same full pipe,
    #    and teardown logging on stderr still exits 130 without hanging.
    script_merged = (
        "import logging, sys, threading, time\n"
        "from quicksand.cli import run as cli_run\n"
        "sys.platform = 'win32'\n"
        "logging.basicConfig(level=logging.INFO, stream=sys.stderr)\n"
        "sigterm = cli_run._SigtermState()\n"
        "def _trigger():\n"
        "    time.sleep(0.15)\n"
        "    sigterm.terminated = True\n"
        "threading.Thread(target=_trigger, daemon=True).start()\n"
        "try:\n"
        "    cli_run._write_output(sys.stdout, 'X' * (2 * 1024 * 1024), sigterm=sigterm)\n"
        "except cli_run._TerminatedError:\n"
        "    logging.warning('teardown after merged 2>&1 stall')\n"
        "    sys.exit(130)\n"
        "sys.exit(1)\n"
    )
    proc_merged = subprocess.Popen(
        [sys.executable, "-c", script_merged],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    try:
        t0 = time.monotonic()
        rc = proc_merged.wait(timeout=5.0)
        assert rc == 130, f"expected clean exit 130 on 2>&1 pipe, got {rc}"
        assert time.monotonic() - t0 < 3.0
    finally:
        if proc_merged.poll() is None:
            proc_merged.kill()
            proc_merged.wait()
        if proc_merged.stdout:
            proc_merged.stdout.close()


def test_read_prompt_propagates_sigterm_on_redirected_stdout(monkeypatch):
    """Redirected prompt flush must propagate _TerminatedError rather than swallowing it."""
    from quicksand.cli import run as cli_run

    sigterm = cli_run._SigtermState()

    class _RaisingStdout:
        def isatty(self) -> bool:
            return False

        def write(self, _text: str) -> int:
            return len(_text)

        def flush(self) -> None:
            sigterm.terminated = True
            raise cli_run._TerminatedError

    monkeypatch.setattr(sys, "stdout", _RaisingStdout())
    monkeypatch.setattr(
        "builtins.input", lambda *_a: (_ for _ in ()).throw(AssertionError("blocked"))
    )
    with pytest.raises(cli_run._TerminatedError):
        cli_run._read_prompt("$ ", sigterm=sigterm)


def test_read_prompt_ctrl_c_unwinds_on_blocked_redirected_prompt(monkeypatch):
    """Ctrl+C during a blocked redirected prompt write unwinds instead of printing ^C to it."""
    from typing import Any

    from quicksand.cli import run as cli_run

    class _InterruptingStdout:
        def isatty(self) -> bool:
            return False

        def write(self, _text: str) -> int:
            raise KeyboardInterrupt

        def flush(self) -> None:
            pass

    monkeypatch.setattr(sys, "stdout", _InterruptingStdout())
    with pytest.raises(cli_run._PromptOutputInterruptedError):
        cli_run._read_prompt("$ ", sigterm=cli_run._SigtermState())

    # _run_interactive_shell must propagate _PromptOutputInterruptedError without
    # attempting to print ^C to the stalled pipe.
    printed_ctrl_c = False

    def _forbid_safe_print(*_args, **_kwargs):
        nonlocal printed_ctrl_c
        printed_ctrl_c = True
        return True

    monkeypatch.setattr(cli_run, "_safe_print", _forbid_safe_print)
    with pytest.raises(cli_run._PromptOutputInterruptedError):
        asyncio.run(cli_run._run_interactive_shell(cast(Any, object())))
    assert not printed_ctrl_c

    # Ctrl+C during input() when redirected stdout is full must also unwind immediately
    # rather than blocking while writing ^C to the stalled pipe.
    monkeypatch.setattr(
        cli_run, "_read_prompt", lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt)
    )
    monkeypatch.setattr(cli_run, "_is_stream_writable", lambda _s: False)
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(cli_run._run_interactive_shell(cast(Any, object())))
    assert not printed_ctrl_c


def test_parse_mount_handles_windows_drive_prefix_and_posix_paths(monkeypatch):
    from quicksand.cli.run import _parse_mount

    monkeypatch.setattr(sys, "platform", "win32")
    assert _parse_mount(r"C:\project:/work") == (r"C:\project", "/work")
    assert _parse_mount("D:/src/app:/app") == ("D:/src/app", "/app")
    assert _parse_mount("/host/dir:/guest/dir") == ("/host/dir", "/guest/dir")
    assert _parse_mount("./rel:/work") == ("./rel", "/work")
    for bad in (r"C:\project", "C:/project", ":/work", "/host:", "nodelim"):
        with pytest.raises(ValueError, match="Invalid mount format"):
            _parse_mount(bad)

    monkeypatch.setattr(sys, "platform", "linux")
    assert _parse_mount("a:/work") == ("a", "/work")
    assert _parse_mount("a:/work:cache") == ("a", "/work:cache")
    assert _parse_mount("/host/dir:/guest/dir") == ("/host/dir", "/guest/dir")
    for bad in (":/work", "/host:", "nodelim"):
        with pytest.raises(ValueError, match="Invalid mount format"):
            _parse_mount(bad)


def test_is_stream_writable_handles_devnull_regular_file_and_windows_pipes(monkeypatch, tmp_path):
    import os

    from quicksand.cli import run as cli_run

    # Non-TTY char devices like /dev/null (which return POLLNVAL on macOS poll())
    # and regular files must be considered writable.
    with open(os.devnull, "w", encoding="utf-8") as devnull:
        assert cli_run._is_stream_writable(devnull) is True
    log_file = tmp_path / "out.txt"
    with open(log_file, "w", encoding="utf-8") as fh:
        assert cli_run._is_stream_writable(fh) is True

    # Windows redirected pipes must return False so Ctrl+C unwinds instead of blocking.
    r_fd, w_fd = os.pipe()
    w_stream = os.fdopen(w_fd, "w", encoding="utf-8")
    try:
        monkeypatch.setattr(sys, "platform", "win32")
        assert cli_run._is_stream_writable(w_stream) is False
    finally:
        w_stream.close()
        os.close(r_fd)


def test_iter_piped_stdin_cancel_does_not_consume_subsequent_bytes():
    """Cancelling _iter_piped_stdin must stop its reader so later bytes stay in the pipe."""
    import os

    r_fd, w_fd = os.pipe()
    r_stream = os.fdopen(r_fd, "rb", buffering=0)
    try:

        async def _run_and_cancel() -> None:
            gen = _iter_piped_stdin(r_stream)
            task = asyncio.create_task(gen.__anext__())
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await gen.aclose()

        asyncio.run(_run_and_cancel())
        os.write(w_fd, b"next-invocation\n")
        assert os.read(r_stream.fileno(), 64) == b"next-invocation\n"
    finally:
        r_stream.close()
        os.close(w_fd)


def test_nonblocking_cli_log_handler_does_not_block_on_full_pipe(tmp_path):
    """Redirected pipe logging never blocks workers; regular files and healthy pipes don't drop."""
    import logging
    import os
    import subprocess
    import time
    from pathlib import Path

    from quicksand.cli import run as cli_run

    # 1. Regular file stderr is not flagged for lossy pipe buffering -> 0 drops on burst.
    log_file = tmp_path / "run.log"
    with open(log_file, "w", encoding="utf-8") as fh:
        assert cli_run._is_nonblocking_log_target(fh) is False

    # 2. Healthy pipe drains bursts cleanly without dropping records (including final error).
    r_fd, w_fd = os.pipe()
    w_stream = os.fdopen(w_fd, "w", encoding="utf-8")
    handler = cli_run._NonBlockingStreamHandler(w_stream)
    handler.setFormatter(logging.Formatter("%(name)s: %(message)s"))
    logger = logging.getLogger("quicksand.test.nonblocking")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(handler)
    chunks: list[bytes] = []

    def _drain_pipe() -> None:
        while True:
            data = os.read(r_fd, 65536)
            if not data:
                break
            chunks.append(data)

    import threading

    reader = threading.Thread(target=_drain_pipe, daemon=True)
    reader.start()
    try:
        for i in range(500):
            logger.debug("burst %d", i)
        logger.error("FINAL ERROR")
        handler.flush(timeout=2.0)
        handler.close()
        w_stream.close()
        reader.join(timeout=2.0)
        output = b"".join(chunks).decode("utf-8")
        assert output.count("quicksand.test.nonblocking: burst ") == 500
        assert "quicksand.test.nonblocking: FINAL ERROR\n" in output
    finally:
        logger.removeHandler(handler)
        if not w_stream.closed:
            w_stream.close()
        os.close(r_fd)

    # 3. Full undrained stderr pipe in a subprocess: worker logs 5000 large lines,
    #    never blocks, and exits cleanly in <2s when aborted.
    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import logging, sys, threading\n"
        "from quicksand.cli import run as cli_run\n"
        "cli_run._configure_cli_logging(logging.INFO)\n"
        "log = logging.getLogger('worker')\n"
        "done = threading.Event()\n"
        "def _work():\n"
        "    for i in range(5000):\n"
        "        log.info('L' * 4096)\n"
        "    done.set()\n"
        "t = threading.Thread(target=_work)\n"
        "t.start()\n"
        "ok = done.wait(2.0)\n"
        "t.join(timeout=1.0)\n"
        "cli_run._abort_cli_log_handlers()\n"
        "sys.exit(0 if ok else 2)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        t0 = time.monotonic()
        rc = proc.wait(timeout=5.0)
        assert rc == 0, f"worker blocked on full stderr pipe (rc={rc})"
        assert time.monotonic() - t0 < 3.0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()


def test_write_stream_direct_handles_partial_and_blocking_writes() -> None:
    """_write_stream_direct completes partial writes, EAGAIN None, and BlockingIOError."""
    from typing import Any, cast

    from quicksand.cli import run as cli_run

    class _FlakyRaw(io.RawIOBase):
        def __init__(self) -> None:
            self.received = bytearray()
            self.calls = 0

        def writable(self) -> bool:
            return True

        def write(self, b: Any) -> int | None:
            data = bytes(memoryview(b))
            self.calls += 1
            if self.calls == 1:
                return None
            if self.calls == 2:
                self.received.extend(data[:2])
                return 2
            if self.calls == 3:
                self.received.extend(data[:3])
                raise BlockingIOError(0, "would block", 3)
            self.received.extend(data)
            return len(data)

    raw = _FlakyRaw()
    wrapper = io.TextIOWrapper(
        cast(Any, raw), encoding="utf-8", line_buffering=False, write_through=True
    )
    cli_run._write_stream_direct(wrapper, "hello nonblocking world!")
    assert bytes(raw.received) == b"hello nonblocking world!"


def test_win_pipe_writer_retries_blocking_io_after_partial_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_WinPipeWriter retries from the current offset after partial write + BlockingIOError."""
    from typing import Any, cast

    from quicksand.cli import run as cli_run

    received = bytearray()
    calls = 0

    def _fake_os_write(fd: int, data: Any) -> int:
        nonlocal calls
        assert fd == 42
        chunk = bytes(data)
        calls += 1
        if calls == 1:
            received.extend(chunk[:3])
            return 3
        if calls == 2:
            raise BlockingIOError(0, "would block")
        received.extend(chunk)
        return len(chunk)

    class _FakeStream:
        def flush(self) -> None:
            pass

        def fileno(self) -> int:
            return 42

    monkeypatch.setattr(cli_run.os, "write", _fake_os_write)
    writer = cli_run._WinPipeWriter()
    try:
        writer.write(cast(Any, _FakeStream()), "hello windows pipe!")
        assert bytes(received) == b"hello windows pipe!"
        assert calls == 3
    finally:
        writer._queue.put(None)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_NONBLOCK pipe semantics")
def test_nonblocking_log_handler_recovers_after_temporary_backpressure() -> None:
    """Temporary BlockingIOError on a full nonblocking stderr pipe must not disable logging."""
    import logging
    import os

    from quicksand.cli import run as cli_run

    r_fd, w_fd = os.pipe()
    os.set_blocking(w_fd, False)
    os.set_blocking(r_fd, False)
    w_stream = os.fdopen(w_fd, "w", encoding="utf-8")
    handler = cli_run._NonBlockingStreamHandler(w_stream, maxsize=4)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger("quicksand.test.backpressure_recovery")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        # Fill the nonblocking pipe completely before emitting a log record.
        filler = b"X" * 4096
        while True:
            try:
                os.write(w_fd, filler)
            except BlockingIOError:
                break

        logger.warning("dropped-during-backpressure")
        handler.flush(timeout=1.0)
        assert not handler._aborted

        # Drain the pipe and confirm subsequent warnings still come through.
        while True:
            try:
                if not os.read(r_fd, 65536):
                    break
            except BlockingIOError:
                break

        logger.warning("recovered-after-drain")
        handler.flush(timeout=1.0)
        handler.close()
        w_stream.close()

        chunks: list[bytes] = []
        while True:
            try:
                data = os.read(r_fd, 65536)
                if not data:
                    break
                chunks.append(data)
            except BlockingIOError:
                break
        output = b"".join(chunks).decode("utf-8", errors="replace")
        assert "recovered-after-drain\n" in output
    finally:
        logger.removeHandler(handler)
        if not w_stream.closed:
            w_stream.close()
        os.close(r_fd)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_NONBLOCK pipe semantics")
def test_write_output_unbuffered_nonblocking_pipe_preserves_all_bytes_and_flags() -> None:
    """python -u with O_NONBLOCK stdout pipe neither drops bytes nor clears O_NONBLOCK."""
    import os
    import subprocess
    import threading
    import time

    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(repo_root / "packages" / "quicksand"),
            str(repo_root / "packages" / "quicksand-core"),
        ]
    )
    script = (
        "import os, sys\n"
        "from quicksand.cli import run as cli_run\n"
        "chunk = 'A' * 8192\n"
        "for _ in range(64):\n"
        "    cli_run._write_output(sys.stdout, chunk)\n"
        "assert not os.get_blocking(1), 'O_NONBLOCK was cleared on inherited stdout'\n"
    )
    r_fd, w_fd = os.pipe()
    os.set_blocking(w_fd, False)
    proc = None
    chunks: list[bytes] = []
    try:
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", script],
            stdin=subprocess.DEVNULL,
            stdout=w_fd,
            stderr=subprocess.PIPE,
            env=env,
        )
        os.close(w_fd)
        w_fd = -1

        def _drain() -> None:
            # Delay briefly so the 64 KiB pipe buffer fills and forces EAGAIN/short writes.
            time.sleep(0.05)
            while True:
                data = os.read(r_fd, 4096)
                if not data:
                    break
                chunks.append(data)

        reader = threading.Thread(target=_drain, daemon=True)
        reader.start()
        rc = proc.wait(timeout=10.0)
        reader.join(timeout=5.0)
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        assert rc == 0, f"subprocess failed (rc={rc}): {stderr_out}"
        assert len(b"".join(chunks)) == 64 * 8192
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stderr is not None:
                proc.stderr.close()


def test_win311_pipe_enospc_retries_for_fifo_but_propagates_for_regular_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Win32 Py3.11 ENOSPC is retried on pipes (S_IFIFO) but propagates on regular files."""
    import errno
    import stat
    from types import SimpleNamespace
    from typing import Any, cast

    from quicksand.cli import run as cli_run

    monkeypatch.setattr(cli_run.sys, "platform", "win32")

    pipe_fd = 9901
    file_fd = 9902
    written_pipe = bytearray()
    enospc_calls = 0

    def fake_fstat(fd: int) -> Any:
        if fd == pipe_fd:
            return SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
        return SimpleNamespace(st_mode=stat.S_IFREG | 0o600)

    def fake_write(fd: int, data: Any) -> int:
        nonlocal enospc_calls
        if fd == file_fd:
            raise OSError(errno.ENOSPC, "No space left on device")
        assert fd == pipe_fd
        if enospc_calls < 2:
            enospc_calls += 1
            raise OSError(errno.ENOSPC, "No space left on device")
        raw = bytes(data)
        written_pipe.extend(raw)
        return len(raw)

    monkeypatch.setattr(cli_run.os, "fstat", fake_fstat)
    monkeypatch.setattr(cli_run.os, "write", fake_write)

    class _FakeStream:
        def __init__(self, fd: int) -> None:
            self._fd = fd

        def flush(self) -> None:
            pass

        def fileno(self) -> int:
            return self._fd

    writer = cli_run._WinPipeWriter()
    try:
        writer.write(cast(Any, _FakeStream(pipe_fd)), "win311-pipe-ok")
        assert written_pipe == b"win311-pipe-ok"
        assert enospc_calls == 2

        with pytest.raises(OSError) as exc_info:
            writer.write(cast(Any, _FakeStream(file_fd)), "disk-full")
        assert exc_info.value.errno == errno.ENOSPC
    finally:
        writer._queue.put(None)
        writer._thread.join(timeout=2.0)


def test_nonblocking_log_handler_handles_win311_pipe_enospc_without_aborting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Win32 Py3.11 ENOSPC on a stderr FIFO drops temporarily instead of aborting logging."""
    import errno
    import logging
    import stat
    from types import SimpleNamespace
    from typing import Any, cast

    from quicksand.cli import run as cli_run

    monkeypatch.setattr(cli_run.sys, "platform", "win32")

    pipe_fd = 9911
    file_fd = 9912
    stalled = True
    written = bytearray()

    def fake_fstat(fd: int) -> Any:
        if fd == pipe_fd:
            return SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
        return SimpleNamespace(st_mode=stat.S_IFREG | 0o600)

    def fake_write(fd: int, data: Any) -> int:
        if fd == file_fd or stalled:
            raise OSError(errno.ENOSPC, "No space left on device")
        raw = bytes(data)
        written.extend(raw)
        return len(raw)

    monkeypatch.setattr(cli_run.os, "fstat", fake_fstat)
    monkeypatch.setattr(cli_run.os, "write", fake_write)

    class _FakeStream:
        def __init__(self, fd: int) -> None:
            self._fd = fd

        def fileno(self) -> int:
            return self._fd

    pipe_handler = cli_run._NonBlockingStreamHandler(cast(Any, _FakeStream(pipe_fd)), maxsize=4)
    pipe_handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger("quicksand.test.win311_enospc")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.addHandler(pipe_handler)
    try:
        logger.warning("dropped-on-enospc")
        pipe_handler.flush(timeout=1.0)
        assert not pipe_handler._aborted

        stalled = False
        logger.warning("recovered-after-enospc")
        pipe_handler.flush(timeout=1.0)
        pipe_handler.close()
        assert b"recovered-after-enospc\n" in bytes(written)
    finally:
        logger.removeHandler(pipe_handler)
        pipe_handler.close()

    file_handler = cli_run._NonBlockingStreamHandler(cast(Any, _FakeStream(file_fd)), maxsize=4)
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(file_handler)
    try:
        logger.warning("genuine-disk-full")
        file_handler.flush(timeout=1.0)
        assert file_handler._aborted
    finally:
        logger.removeHandler(file_handler)
        file_handler.close()


def test_win_pipe_writer_interrupt_during_queue_put_marks_stalled_and_cancels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ctrl+C landing as _queue.put() returns still sets _stalled and cancels the write."""
    import threading
    from typing import Any, cast

    from quicksand.cli import run as cli_run

    class _FakeStream:
        def flush(self) -> None:
            pass

        def fileno(self) -> int:
            return 9921

    writer = cli_run._WinPipeWriter()
    captured_cancel: list[threading.Event] = []
    real_put = writer._queue.put

    def interrupting_put(item: Any, *args: Any, **kwargs: Any) -> None:
        if item is not None:
            _fd, _data, done, cancel, _err = item
            captured_cancel.append(cancel)
            done.set()
            raise KeyboardInterrupt
        real_put(item, *args, **kwargs)

    monkeypatch.setattr(writer._queue, "put", interrupting_put)
    try:
        with pytest.raises(KeyboardInterrupt):
            writer.write(cast(Any, _FakeStream()), "hello")
        assert writer._stalled is True
        assert len(captured_cancel) == 1
        assert captured_cancel[0].is_set()
    finally:
        real_put(None)
        writer._thread.join(timeout=2.0)


@pytest.mark.asyncio
async def test_interactive_shell_streams_stderr_once(monkeypatch, capsys):
    commands = iter(["printf hello", "sleep 60", "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(commands))

    class _FakeSandbox:
        async def execute(self, command, *, on_stdout, on_stderr, **kwargs):
            if command == "printf hello":
                on_stdout("hello")
                return ExecuteResult(stdout="", stderr="", exit_code=0)
            on_stderr("warning\n")
            on_stderr("Stream timed out after 35s")
            return ExecuteResult(stdout="", stderr="Stream timed out after 35s", exit_code=-1)

    await _run_interactive_shell(_FakeSandbox())

    captured = capsys.readouterr()
    assert captured.out == "$ hello\n$ $ "
    assert captured.err == "warning\nStream timed out after 35s\n"
