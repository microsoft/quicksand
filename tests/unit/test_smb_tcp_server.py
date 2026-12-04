"""Unit tests for QuicksandSMBTCPServer (the Windows loopback TCP SMB server).

These run on every platform — the server binds 127.0.0.1 and serves the
pure-Python SMB3 implementation over a socket, independent of any VM.
"""

from __future__ import annotations

import os
import socket
import struct
from unittest.mock import patch

import pytest
from quicksand_core.host.smb import (
    QuicksandSMBServer,
    QuicksandSMBTCPServer,
    QuicksandSMBUnixServer,
    WindowsSMBServer,
    create_smb_server,
)
from quicksand_smb._protocol import SMB2_MAGIC, Command


def _frame(data: bytes) -> bytes:
    """Add NetBIOS framing (4-byte big-endian length prefix)."""
    return struct.pack(">I", len(data)) + data


def _smb_header(command: int) -> bytes:
    """Build a minimal SMB2 sync request header."""
    return struct.pack(
        "<4sHHIHHIIQIIQ16s",
        SMB2_MAGIC,
        64,  # StructureSize
        0,  # CreditCharge
        0,  # Status
        command,
        1,  # CreditRequest
        0,  # Flags
        0,  # NextCommand
        0,  # MessageId
        0,  # Reserved/ProcessId
        0,  # TreeId
        0,  # SessionId
        b"\x00" * 16,  # Signature
    )


def _negotiate_frame() -> bytes:
    """A framed SMB2 NEGOTIATE request advertising dialect 3.0."""
    dialects = struct.pack("<H", 0x0300)
    body = struct.pack("<HHHHI16sIHH", 36, 1, 0, 0, 0, os.urandom(16), 0, 0, 0)
    body = body[:36] + dialects
    return _frame(_smb_header(Command.NEGOTIATE) + body)


def _read_status(data: bytes) -> int:
    """Extract NTSTATUS from a framed SMB2 response buffer."""
    length = struct.unpack_from(">I", data, 0)[0]
    payload = data[4 : 4 + length]
    return struct.unpack_from("<I", payload, 8)[0]


@pytest.fixture
def tcp_server():
    srv = QuicksandSMBTCPServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


class TestLifecycle:
    def test_start_binds_loopback_port(self, tcp_server):
        assert tcp_server.port > 0
        # The port accepts connections while running.
        c = socket.create_connection(("127.0.0.1", tcp_server.port), timeout=3)
        c.close()

    def test_credentials_are_guest(self, tcp_server):
        assert tcp_server.credentials == ("guest", "")

    def test_get_guestfwd_cmd_is_none(self, tcp_server):
        # None routes mounts through the slirp gateway, not a guestfwd tunnel.
        assert tcp_server.get_guestfwd_cmd() is None

    def test_stop_closes_listener(self):
        srv = QuicksandSMBTCPServer()
        srv.start()
        assert srv.port != 0
        assert srv._accept_thread is not None and srv._accept_thread.is_alive()
        srv.stop()
        # stop() must tear down cleanly: port reset, listener socket dropped,
        # accept thread joined. (We don't assert that connecting to the freed
        # port now refuses — the OS may briefly accept or reuse an ephemeral
        # port after close, which makes that check racy on Linux CI.)
        assert srv.port == 0
        assert srv._server_sock is None
        assert srv._accept_thread is None
        assert srv._stopping.is_set()


class TestShareConfig:
    def test_add_and_remove_share(self, tcp_server, tmp_path):
        name = tcp_server.add_share(str(tmp_path), readonly=True)
        assert name.startswith("QUICKSAND_")
        shares = tcp_server.list_shares()
        assert len(shares) == 1
        assert shares[0]["host_path"] == str(tmp_path)
        assert shares[0]["readonly"] is True

        tcp_server.remove_share(name)
        assert tcp_server.list_shares() == []

    def test_add_share_creates_missing_dir(self, tcp_server, tmp_path):
        target = tmp_path / "made" / "bythserver"
        tcp_server.add_share(str(target), readonly=False)
        assert target.is_dir()

    def test_add_share_and_mount_accept_path_objects(self, tcp_server, tmp_path):
        from quicksand_core import Mount

        mount = Mount(host=tmp_path, guest="/mnt/data", readonly=True)
        assert mount.host == str(tmp_path)
        assert isinstance(mount.host, str)

        name = tcp_server.add_share(tmp_path, readonly=True)
        shares = tcp_server.list_shares()
        assert len(shares) == 1
        assert shares[0]["share_name"] == name
        assert shares[0]["host_path"] == str(tmp_path)

    def test_failed_revocation_is_not_reported_as_removed(self, tcp_server, tmp_path):
        name = tcp_server.add_share(str(tmp_path))
        with (
            patch("quicksand_core.host.smb.os.replace", side_effect=OSError("write failed")),
            pytest.raises(OSError, match="write failed"),
        ):
            tcp_server.remove_share(name)
        assert [share["share_name"] for share in tcp_server.list_shares()] == [name]


class TestServeSocket:
    def test_negotiate_round_trip(self, tcp_server, tmp_path):
        """A real client connection gets a successful NEGOTIATE response."""
        tcp_server.add_share(str(tmp_path), readonly=False)

        c = socket.create_connection(("127.0.0.1", tcp_server.port), timeout=5)
        try:
            c.sendall(_negotiate_frame())
            # Read the 4-byte length prefix, then the payload.
            header = b""
            while len(header) < 4:
                chunk = c.recv(4 - len(header))
                assert chunk, "server closed before responding"
                header += chunk
            length = struct.unpack(">I", header)[0]
            payload = b""
            while len(payload) < length:
                chunk = c.recv(length - len(payload))
                assert chunk, "truncated response"
                payload += chunk
        finally:
            c.close()

        assert payload[:4] == SMB2_MAGIC
        assert struct.unpack_from("<I", payload, 8)[0] == 0  # STATUS_SUCCESS

    def test_multiple_sequential_connections(self, tcp_server, tmp_path):
        """The listener keeps serving after a connection closes."""
        tcp_server.add_share(str(tmp_path), readonly=False)
        for _ in range(3):
            c = socket.create_connection(("127.0.0.1", tcp_server.port), timeout=5)
            try:
                c.sendall(_negotiate_frame())
                resp = c.recv(4096)
                assert resp[4:8] == SMB2_MAGIC
            finally:
                c.close()


class TestFactory:
    def test_non_windows_returns_guestfwd_server(self):
        with patch("quicksand_core.host.smb.sys.platform", "linux"):
            srv = create_smb_server()
        assert isinstance(srv, QuicksandSMBServer)
        assert not isinstance(srv, QuicksandSMBTCPServer)

    def test_windows_default_returns_tcp_server(self):
        with (
            patch("quicksand_core.host.smb.sys.platform", "win32"),
            patch.dict(os.environ, {}, clear=False),
        ):
            os.environ.pop("QUICKSAND_WINDOWS_NATIVE_SMB", None)
            srv = create_smb_server()
        assert isinstance(srv, QuicksandSMBTCPServer)

    def test_windows_native_opt_in(self):
        with (
            patch("quicksand_core.host.smb.sys.platform", "win32"),
            patch.dict(os.environ, {"QUICKSAND_WINDOWS_NATIVE_SMB": "1"}, clear=False),
        ):
            srv = create_smb_server()
        assert isinstance(srv, WindowsSMBServer)

    def test_for_netstack_non_windows_returns_unix_server(self):
        with patch("quicksand_core.host.smb.sys.platform", "linux"):
            srv = create_smb_server(for_netstack=True)
        assert isinstance(srv, QuicksandSMBUnixServer)

    def test_for_netstack_windows_default_returns_tcp_server(self):
        with (
            patch("quicksand_core.host.smb.sys.platform", "win32"),
            patch.dict(os.environ, {}, clear=False),
        ):
            os.environ.pop("QUICKSAND_WINDOWS_NATIVE_SMB", None)
            srv = create_smb_server(for_netstack=True)
        assert isinstance(srv, QuicksandSMBTCPServer)

    def test_for_netstack_windows_native_opt_in(self):
        with (
            patch("quicksand_core.host.smb.sys.platform", "win32"),
            patch.dict(os.environ, {"QUICKSAND_WINDOWS_NATIVE_SMB": "1"}, clear=False),
        ):
            srv = create_smb_server(for_netstack=True)
        assert isinstance(srv, WindowsSMBServer)


class TestInProcessHardening:
    def test_oversized_frame_rejected_before_allocation(self, tcp_server, tmp_path):
        """A peer declaring a huge NetBIOS frame length is disconnected without OOM."""
        from quicksand_smb._protocol import MAX_FRAME_SIZE, read_frame_from_sock

        s1, s2 = socket.socketpair()
        try:
            # Send only the 4-byte length prefix claiming 256 MiB (no body bytes).
            s1.sendall(struct.pack(">I", 0x10000000))
            with pytest.raises(ValueError, match="outside allowed range"):
                read_frame_from_sock(s2)

            s1.sendall(struct.pack(">I", 0))
            with pytest.raises(ValueError, match="outside allowed range"):
                read_frame_from_sock(s2)
            assert MAX_FRAME_SIZE <= 0x00FFFFFF
        finally:
            s1.close()
            s2.close()

        # On the live threaded server, sending an oversized length drops only that
        # connection and leaves the server healthy for subsequent clients.
        tcp_server.add_share(str(tmp_path), readonly=False)
        bad = socket.create_connection(("127.0.0.1", tcp_server.port), timeout=5)
        try:
            bad.sendall(struct.pack(">I", 0x10000000))
            bad.settimeout(5)
            assert bad.recv(64) == b""
        finally:
            bad.close()

        good = socket.create_connection(("127.0.0.1", tcp_server.port), timeout=5)
        try:
            good.sendall(_negotiate_frame())
            resp = good.recv(4096)
            assert resp[4:8] == SMB2_MAGIC
        finally:
            good.close()

    def test_oversized_read_rejected_before_pread(self, tmp_path):
        """SMB2 READ requests exceeding MAX_READ_SIZE fail with STATUS_INVALID_PARAMETER."""
        from quicksand_smb._files import HandleInfo, HandleManager, OpenFileBudget, handle_read
        from quicksand_smb._negotiate import MAX_READ_SIZE
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_INVALID_PARAMETER

        target = tmp_path / "sample.bin"
        target.write_bytes(b"hello")
        budget = OpenFileBudget(limit=4)
        assert budget.acquire()
        fd = os.open(str(target), os.O_RDONLY)
        handles = HandleManager(fd_budget=budget)
        fid = handles.allocate(
            HandleInfo(fd=fd, path=target, is_dir=False, tree_id=1, readonly=True)
        )
        try:
            hdr_bytes = _smb_header(Command.READ)
            # READ body: StructSize(49), Pad(1), Flags(1), Len(4), Offset(8), FileId(16), ...
            body = struct.pack(
                "<HBBIQ16sIIIHH",
                49,
                0,
                0,
                MAX_READ_SIZE + 1,
                0,
                fid,
                0,
                0,
                0,
                0,
                0,
            )
            req = SMBRequest(header=parse_header(hdr_bytes), payload=body, raw=hdr_bytes + body)
            with patch("quicksand_smb._files._pread") as mock_pread:
                resp = handle_read(req, handles)
            mock_pread.assert_not_called()
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_INVALID_PARAMETER
        finally:
            handles.close_all()
        assert budget.in_use == 0

    def test_open_file_budget_bounds_fds_across_sessions_and_releases(self, tmp_path):
        """Aggregate OpenFileBudget caps open regular-file FDs across HandleManagers."""
        from quicksand_smb._files import (
            FILE_OPEN,
            FILE_READ_DATA,
            HandleManager,
            OpenFileBudget,
            handle_close,
            handle_create,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_SUCCESS, STATUS_TOO_MANY_OPENED_FILES

        for i in range(3):
            (tmp_path / f"f{i}.txt").write_text(f"data-{i}")

        budget = OpenFileBudget(limit=2)
        hm1 = HandleManager(fd_budget=budget)
        hm2 = HandleManager(fd_budget=budget)

        def _make_create(name: str) -> SMBRequest:
            name_bytes = name.encode("utf-16-le")
            hdr_bytes = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    FILE_READ_DATA,
                    0,
                    0,
                    FILE_OPEN,
                    0,
                    64 + 56,
                    len(name_bytes),
                    0,
                    0,
                )
                + name_bytes
            )
            return SMBRequest(header=parse_header(hdr_bytes), payload=body, raw=hdr_bytes + body)

        def _make_close(file_id: bytes) -> SMBRequest:
            hdr_bytes = _smb_header(Command.CLOSE)
            body = struct.pack("<HHI", 24, 0, 0) + file_id
            return SMBRequest(header=parse_header(hdr_bytes), payload=body, raw=hdr_bytes + body)

        try:
            r0 = handle_create(_make_create("f0.txt"), tmp_path, False, hm1, tree_id=1)
            assert struct.unpack_from("<I", r0, 8)[0] == STATUS_SUCCESS
            fid0 = r0[64 + 64 : 64 + 80]

            r1 = handle_create(_make_create("f1.txt"), tmp_path, False, hm2, tree_id=1)
            assert struct.unpack_from("<I", r1, 8)[0] == STATUS_SUCCESS
            assert budget.in_use == 2

            # Third open across either session hits the shared cap without opening another FD.
            r2 = handle_create(_make_create("f2.txt"), tmp_path, False, hm1, tree_id=1)
            assert struct.unpack_from("<I", r2, 8)[0] == STATUS_TOO_MANY_OPENED_FILES
            assert budget.in_use == 2

            # Closing fid0 returns its slot so f2.txt can open.
            rc = handle_close(_make_close(fid0), hm1)
            assert struct.unpack_from("<I", rc, 8)[0] == STATUS_SUCCESS
            assert budget.in_use == 1

            r2_retry = handle_create(_make_create("f2.txt"), tmp_path, False, hm1, tree_id=1)
            assert struct.unpack_from("<I", r2_retry, 8)[0] == STATUS_SUCCESS
            assert budget.in_use == 2
        finally:
            hm1.close_all()
            hm2.close_all()
        assert budget.in_use == 0

    def test_accept_loop_survives_transient_emfile(self, tmp_path):
        """Transient EMFILE during accept() retries instead of killing the SMB listener."""
        import errno
        import threading
        from typing import cast

        srv = QuicksandSMBTCPServer()
        srv._config_path = tmp_path / "smb.json"
        srv.add_share(str(tmp_path), readonly=False)

        s_client, s_server = socket.socketpair()
        calls = 0
        served = threading.Event()

        class _FakeListener:
            def accept(self):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise OSError(errno.EMFILE, "Too many open files")
                if calls == 2:
                    return s_server, ("127.0.0.1", 0)
                srv._stopping.set()
                raise TimeoutError

        def _fake_serve(conn, config, config_path=None):
            served.set()

        try:
            with patch("quicksand_smb.serve_socket", side_effect=_fake_serve):
                srv._stopping.clear()
                srv._accept_loop(cast(socket.socket, _FakeListener()))
            assert calls >= 2
            assert served.wait(timeout=2)
        finally:
            s_client.close()
            s_server.close()
            srv.stop()
