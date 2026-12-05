"""Fixtures for full network tests - shared sandbox allowing PUBLIC and LAN egress."""

from __future__ import annotations

import ipaddress
import socket
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
import pytest_asyncio
from quicksand import LAN, PUBLIC, Egress, NetworkPolicy, Sandbox

from tests.conftest import has_qemu
from tests.integration.conftest import _skip_or_fail_live, get_vm_type

_GUEST_SUBNET = ipaddress.IPv4Network("10.0.2.0/24")


def _discover_host_non_loopback_ipv4() -> str:
    """Return a non-loopback host IPv4 address outside the 10.0.2.0/24 guest subnet."""
    # Prefer the kernel's default egress interface address (UDP connect performs
    # a local route lookup without sending packets).
    candidates: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            candidates.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(str(info[4][0]))
    except OSError:
        pass
    for raw in candidates:
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            continue
        if (
            addr.is_loopback
            or addr.is_unspecified
            or addr.is_link_local
            or addr.is_multicast
            or addr in _GUEST_SUBNET
        ):
            continue
        return str(addr)
    raise RuntimeError(
        "Unable to discover a non-loopback host IPv4 address outside 10.0.2.0/24 "
        "for unrestricted tests"
    )


class _UnrestrictedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"unrestricted-ok:{self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def host_loopback_http_server():
    """Job-owned HTTP server bound to 127.0.0.1 (reached via localhost -> fake IP)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UnrestrictedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_port
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def host_non_loopback_http_server():
    """Job-owned HTTP server bound to the runner's non-loopback IPv4 interface."""
    host_ip = _discover_host_non_loopback_ipv4()
    server = ThreadingHTTPServer((host_ip, 0), _UnrestrictedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Verify the host firewall allows inbound traffic on this non-loopback
        # interface before attributing failures to guest egress. Bypass any
        # environment HTTP proxy so the probe always targets the local listener.
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f"http://{host_ip}:{server.server_port}/probe", timeout=3.0) as resp:
                probe_ok = resp.status == 200
        except Exception as exc:
            probe_ok = False
            probe_err = exc
        else:
            probe_err = None

        if not probe_ok:
            msg = (
                f"Host firewall blocked self-probe to non-loopback listener "
                f"http://{host_ip}:{server.server_port}/probe: {probe_err}"
            )
            if sys.platform == "linux":
                raise RuntimeError(msg)
            pytest.skip(msg)

        yield host_ip, server.server_port
    finally:
        server.shutdown()
        server.server_close()


@pytest_asyncio.fixture(scope="module")
async def shared_sandbox(real_image, real_kernel):
    """Module-scoped sandbox with PUBLIC + LAN egress enabled.

    All tests in this group share one sandbox with
    ``NetworkPolicy(Egress.allow(PUBLIC, LAN), inspect_sni=False)``.
    """
    if not has_qemu():
        _skip_or_fail_live("QEMU not installed")

    sandbox = Sandbox(
        image=f"pypi://quicksand-{get_vm_type()}",
        network=NetworkPolicy(Egress.allow(PUBLIC, LAN), inspect_sni=False),
    )
    await sandbox.start()
    try:
        yield sandbox
    finally:
        await sandbox.stop()
