"""Fixtures for host-enforced NetworkPolicy integration tests."""

from __future__ import annotations

import asyncio
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from quicksand import (
    Egress,
    Forward,
    Guest,
    Host,
    Ingress,
    Mount,
    NetworkPolicy,
    Sandbox,
)

from tests.conftest import has_qemu
from tests.integration.conftest import get_vm_type

GUEST_FWD_PORT = 8081
GUEST_INGRESS_PORT = 8090


def _skip_or_fail_live(reason: str) -> None:
    if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1":
        pytest.fail(f"QUICKSAND_NET_REQUIRE_LIVE=1: {reason}")
    pytest.skip(reason)


class _EchoPathHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"host-ok:{self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def host_http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoPathHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def host_port80_server():
    """Controlled loopback HTTP server on port 80 when host privileges allow it."""
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 80), _EchoPathHandler)
    except OSError as exc:
        if os.environ.get("QUICKSAND_NET_REQUIRE_LIVE") == "1" and sys.platform == "linux":
            pytest.fail(
                f"QUICKSAND_NET_REQUIRE_LIVE=1 on Linux requires binding 127.0.0.1:80: {exc}"
            )
        yield None
        return
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def policy_mount_dir(integration_tmp_dir: Path) -> Path:
    mount_dir = integration_tmp_dir / "policy-smb"
    mount_dir.mkdir(parents=True, exist_ok=True)
    (mount_dir / "seed.txt").write_text("from-host-under-policy\n")
    return mount_dir


def initial_policy() -> NetworkPolicy:
    return NetworkPolicy(
        Egress.allow("example.com", ports=[80, 443]),
        Ingress.allow("127.0.0.1/32", ports=GUEST_INGRESS_PORT),
        Ingress.deny(ports=GUEST_INGRESS_PORT),
    )


@pytest_asyncio.fixture(scope="module")
async def policy_sandbox(real_image, real_kernel, host_http_server, policy_mount_dir: Path):
    if not has_qemu():
        _skip_or_fail_live("QEMU not installed")

    try:
        from quicksand_net import get_binary_path

        get_binary_path()
    except (ImportError, FileNotFoundError) as exc:
        _skip_or_fail_live(f"quicksand-net binary not available: {exc}")

    sandbox = Sandbox(
        image=f"pypi://quicksand-{get_vm_type()}",
        mounts=[Mount(host=policy_mount_dir, guest="/mnt/policy-host")],
        port_forwards=[
            Forward(Guest(GUEST_FWD_PORT), Host(host_http_server.server_port)),
            Forward(Host(0), Guest(GUEST_INGRESS_PORT), id="boot-web"),
        ],
        network=initial_policy(),
    )
    await sandbox.start()
    try:
        await _wait_for_network(sandbox)

        # Start a tiny deterministic TCP responder inside the guest for ingress tests
        # (works on Alpine busybox nc, Python images, and minimal Ubuntu perl-base).
        port_hex = f"{GUEST_INGRESS_PORT:04X}"
        start_res = await sandbox.execute(
            "if command -v nc >/dev/null 2>&1 && nc --help 2>&1 | grep -q -- '-e'; then "
            f"setsid nc -lk -p {GUEST_INGRESS_PORT} "
            "-e /bin/sh -c 'echo guest-ingress-ok' </dev/null >/dev/null 2>&1 & "
            "elif command -v python3 >/dev/null 2>&1; then "
            "setsid python3 -c "
            "'import socket; s=socket.socket(); "
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
            f's.bind(("0.0.0.0",{GUEST_INGRESS_PORT})); s.listen(8)\n'
            'while True:\n c,_=s.accept(); c.sendall(b"guest-ingress-ok\\n"); c.close()\' '
            "</dev/null >/dev/null 2>&1 & "
            "else "
            "setsid perl -MSocket -e "
            "'socket(my $s,PF_INET,SOCK_STREAM,0) or die $!; "
            "setsockopt($s,SOL_SOCKET,SO_REUSEADDR,1) or die $!; "
            f"bind($s,sockaddr_in({GUEST_INGRESS_PORT},INADDR_ANY)) or die $!; "
            "listen($s,8) or die $!; "
            'while(accept(my $c,$s)){print $c "guest-ingress-ok\\n"; close $c}\' '
            "</dev/null >/dev/null 2>&1 & "
            "fi\n"
            "for _ in $(seq 1 50); do "
            f'grep -q ":{port_hex} [0-9A-F:]* 0A " '
            "/proc/net/tcp /proc/net/tcp6 2>/dev/null && exit 0; "
            "sleep 0.1; "
            "done; "
            "cat /proc/net/tcp /proc/net/tcp6 >&2 2>/dev/null; "
            "exit 1",
            timeout=15.0,
        )
        assert start_res.exit_code == 0, (
            f"Guest ingress TCP responder failed to listen on :{GUEST_INGRESS_PORT}: "
            f"{start_res.stderr}"
        )

        yield sandbox
    finally:
        await sandbox.stop()


async def _wait_for_network(sandbox: Sandbox, timeout: float = 15.0) -> None:
    for _ in range(int(timeout / 0.5)):
        result = await sandbox.execute(
            "awk '$2 == \"00000000\" { found = 1 } END { exit !found }' /proc/net/route",
            timeout=5.0,
        )
        if result.exit_code == 0:
            return
        await asyncio.sleep(0.5)
    raise RuntimeError("guest network did not come up")
