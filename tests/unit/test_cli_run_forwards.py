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


def test_cmd_async_one_shot_execution_streams_output_and_exit_code(monkeypatch, capsys):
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
            "python:3.12-slim",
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


@pytest.mark.parametrize("bad_timeout", ["0", "-5", "nan", "inf"])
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
