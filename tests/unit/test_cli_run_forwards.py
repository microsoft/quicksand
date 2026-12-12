"""Unit tests for ``quicksand run`` argument parsing."""

from __future__ import annotations

import argparse

import pytest
from quicksand.cli.run import _add_arguments, _parse_forward, _resolve_network
from quicksand_core import LAN, PUBLIC, Egress, Forward, Guest, Host, Ingress, NetworkPolicy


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


@pytest.mark.asyncio
async def test_interactive_shell_streams_stderr_once(monkeypatch, capsys):
    from quicksand.cli.run import _run_interactive_shell
    from quicksand_core import ExecuteResult

    commands = iter(["sleep 60", "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(commands))

    class _FakeSandbox:
        async def execute(self, _command, *, on_stdout=None, on_stderr=None):
            if on_stderr is not None:
                on_stderr("Stream timed out after 35s")
            return ExecuteResult(stdout="", stderr="Stream timed out after 35s", exit_code=-1)

    await _run_interactive_shell(_FakeSandbox())

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Stream timed out after 35s\n"
