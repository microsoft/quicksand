"""Unit tests for QuicksandSMBTCPServer (the Windows loopback TCP SMB server).

These run on every platform — the server binds 127.0.0.1 and serves the
pure-Python SMB3 implementation over a socket, independent of any VM.
"""

from __future__ import annotations

import contextlib
import os
import socket
import struct
import sys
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
        handles = HandleManager(fd_budget=budget)
        fd = os.open(str(target), os.O_RDONLY)
        try:
            fid = handles.allocate(
                HandleInfo(fd=fd, path=target, is_dir=False, tree_id=1, readonly=True)
            )
            fd = -1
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
            if fd >= 0:
                os.close(fd)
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

        def _fake_serve(conn, config, config_path=None, **_kwargs):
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

    def test_compound_response_budget_rejects_excess_reads_before_pread(self, tmp_path):
        """Compound responses stay within max_response_size and stop invoking _pread."""
        import quicksand_smb._files as smb_files
        from quicksand_smb import _serve_loop
        from quicksand_smb._config import ShareConfig, SMBConfig
        from quicksand_smb._protocol import split_compound
        from quicksand_smb._status import STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS

        data_file = tmp_path / "big.bin"
        data_file.write_bytes(b"A" * (64 * 1024))

        config = SMBConfig(shares={"SHARE": ShareConfig(host_path=str(tmp_path), readonly=True)})

        # Frame 1: TREE_CONNECT to SHARE
        unc_bytes = r"\\10.0.2.100\SHARE".encode("utf-16-le")
        tc_frame = (
            _smb_header(Command.TREE_CONNECT)
            + struct.pack("<HHHH", 9, 0, 64 + 8, len(unc_bytes))
            + unc_bytes
        )

        # Frame 2: CREATE big.bin on tree_id=1
        name_bytes = "big.bin".encode("utf-16-le")
        create_hdr = struct.pack(
            "<4sHHIHHIIQIIQ16s",
            SMB2_MAGIC,
            64,
            0,
            0,
            Command.CREATE,
            1,
            0,
            0,
            2,
            0,
            1,
            1,
            b"\x00" * 16,
        )
        create_body = (
            struct.pack(
                "<HBBIqQIIIIIHHII",
                57,
                0,
                0,
                0,
                0,
                0,
                0x80000000,
                0,
                7,
                smb_files.FILE_OPEN,
                0,
                64 + 56,
                len(name_bytes),
                0,
                0,
            )
            + name_bytes
        )
        create_frame = create_hdr + create_body

        def _make_read_msg(file_id: bytes, msg_id: int, length: int, *, next_cmd: int) -> bytes:
            hdr = struct.pack(
                "<4sHHIHHIIQIIQ16s",
                SMB2_MAGIC,
                64,
                0,
                0,
                Command.READ,
                1,
                0,
                next_cmd,
                msg_id,
                0,
                1,
                1,
                b"\x00" * 16,
            )
            body = (
                struct.pack("<HBBIQ", 49, 0, 0, length, 0)
                + file_id
                + struct.pack("<IIIHH", 0, 0, 0, 0, 0)
            )
            msg = hdr + body
            if next_cmd:
                pad = (8 - (len(msg) % 8)) % 8
                msg += b"\x00" * pad
            return msg

        responses: list[bytes] = []
        stage = 0

        def _read_next() -> bytes:
            nonlocal stage
            stage += 1
            if stage == 1:
                return tc_frame
            if stage == 2:
                return create_frame
            if stage == 3:
                create_resp = responses[-1]
                assert struct.unpack_from("<I", create_resp, 8)[0] == STATUS_SUCCESS
                fid = create_resp[64 + 64 : 64 + 80]
                sample_len = len(_make_read_msg(fid, 10, 65536, next_cmd=128))
                # 8 x 64 KiB READs in one compound against a 192 KiB response ceiling.
                return b"".join(
                    _make_read_msg(fid, 10 + i, 65536, next_cmd=sample_len if i < 7 else 0)
                    for i in range(8)
                )
            raise EOFError

        pread_calls = 0
        orig_pread = smb_files._pread

        def _counting_pread(fd: int, size: int, offset: int) -> bytes:
            nonlocal pread_calls
            pread_calls += 1
            return orig_pread(fd, size, offset)

        max_resp = 192 * 1024
        with patch.object(smb_files, "_pread", side_effect=_counting_pread):
            _serve_loop(_read_next, responses.append, config, max_response_size=max_resp)

        assert len(responses) == 3
        compound_resp = responses[2]
        assert len(compound_resp) <= max_resp
        sub_resps = split_compound(compound_resp)
        assert len(sub_resps) == 8
        statuses = [struct.unpack_from("<I", r, 8)[0] for r in sub_resps]
        assert statuses[:2] == [STATUS_SUCCESS, STATUS_SUCCESS]
        assert all(s == STATUS_INSUFFICIENT_RESOURCES for s in statuses[2:])
        assert pread_calls == 2

        # Malformed NextCommand (< 64) must raise ValueError in split_compound.
        bad_hdr = struct.pack(
            "<4sHHIHHIIQIIQ16s",
            SMB2_MAGIC,
            64,
            0,
            0,
            Command.ECHO,
            1,
            0,
            8,  # Invalid: smaller than 64-byte SMB2 header
            1,
            0,
            0,
            0,
            b"\x00" * 16,
        )
        with pytest.raises(ValueError, match="NextCommand"):
            split_compound(bad_hdr + b"\x00" * 8)

    def test_directory_enumeration_streams_and_releases_fd_budget(self, tmp_path):
        """QUERY_DIRECTORY streams os.scandir in O(1) memory and tracks fd_budget."""
        from quicksand_smb._files import (
            FILE_OPEN,
            HandleManager,
            OpenFileBudget,
            handle_close,
            handle_create,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_BOTH_DIRECTORY_INFORMATION,
            SMB2_RESTART_SCANS,
            handle_query_directory,
        )
        from quicksand_smb._status import (
            STATUS_NO_MORE_FILES,
            STATUS_SUCCESS,
            STATUS_TOO_MANY_OPENED_FILES,
        )

        expected_files = {f"entry_{i:03d}.txt" for i in range(40)}
        for name in expected_files:
            (tmp_path / name).write_text("x")

        budget = OpenFileBudget(limit=2)
        hm = HandleManager(fd_budget=budget)
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": True}}
        tree_map = {1: "SHARE"}

        def _open_dir() -> bytes:
            hdr = _smb_header(Command.CREATE)
            body = struct.pack(
                "<HBBIqQIIIIIHHII",
                57,
                0,
                0,
                0,
                0,
                0,
                0x80000000,
                0,
                7,
                FILE_OPEN,
                0,
                64 + 56,
                0,
                0,
                0,
            )
            resp = handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                True,
                hm,
                tree_id=1,
            )
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
            return resp[64 + 64 : 64 + 80]

        def _query_page(fid: bytes, *, flags: int = 0, out_len: int = 512) -> tuple[int, list[str]]:
            pattern = "*".encode("utf-16-le")
            hdr = _smb_header(Command.QUERY_DIRECTORY)
            body = (
                struct.pack("<HBBI", 33, FILE_BOTH_DIRECTORY_INFORMATION, flags, 0)
                + fid
                + struct.pack("<HHI", 64 + 32, len(pattern), out_len)
                + pattern
            )
            resp = handle_query_directory(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            status = struct.unpack_from("<I", resp, 8)[0]
            if status != STATUS_SUCCESS:
                return status, []
            buf_off, buf_len = struct.unpack_from("<HI", resp, 64 + 2)
            buf = resp[buf_off : buf_off + buf_len]
            names: list[str] = []
            off = 0
            while off < len(buf):
                next_off = struct.unpack_from("<I", buf, off)[0]
                name_len = struct.unpack_from("<I", buf, off + 60)[0]
                names.append(buf[off + 94 : off + 94 + name_len].decode("utf-16-le"))
                if next_off == 0:
                    break
                off += next_off
            return status, names

        try:
            fid = _open_dir()
            info = hm.get(fid)
            assert info is not None
            assert not hasattr(info, "dir_entries")

            seen: list[str] = []
            pages = 0
            while True:
                status, page_names = _query_page(fid, out_len=512)
                if status == STATUS_NO_MORE_FILES:
                    break
                assert status == STATUS_SUCCESS
                pages += 1
                seen.extend(page_names)
                if pages == 1:
                    # Mid-scan iterator holds exactly one fd_budget slot.
                    assert info.dir_iter is not None
                    assert budget.in_use == 1

            assert pages > 2
            assert set(seen) == expected_files | {".", ".."}
            assert len(seen) == len(expected_files) + 2
            # Exhausting the iterator releases the fd_budget slot immediately.
            assert info.dir_iter is None
            assert budget.in_use == 0

            # Restarting mid-scan replaces the iterator without leaking a budget slot.
            status, _ = _query_page(fid, flags=SMB2_RESTART_SCANS, out_len=512)
            assert status == STATUS_SUCCESS
            assert budget.in_use == 1
            status, _ = _query_page(fid, flags=SMB2_RESTART_SCANS, out_len=512)
            assert status == STATUS_SUCCESS
            assert budget.in_use == 1

            # When budget is full, opening a new scandir iterator fails cleanly.
            fid2 = _open_dir()
            status, _ = _query_page(fid2, out_len=512)
            assert status == STATUS_SUCCESS
            assert budget.in_use == 2

            fid3 = _open_dir()
            status, _ = _query_page(fid3, out_len=512)
            assert status == STATUS_TOO_MANY_OPENED_FILES
            assert budget.in_use == 2

            # Closing an active directory handle releases its scandir iterator and budget slot.
            close_hdr = _smb_header(Command.CLOSE)
            close_body = struct.pack("<HHI", 24, 0, 0) + fid
            handle_close(
                SMBRequest(
                    header=parse_header(close_hdr), payload=close_body, raw=close_hdr + close_body
                ),
                hm,
            )
            assert budget.in_use == 1
        finally:
            hm.close_all()
        assert budget.in_use == 0

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs unavailable")
    def test_fifo_create_rejected_without_blocking(self, tmp_path):
        """Opening a FIFO in a mounted directory fails fast without hanging or leaking fd_budget."""
        from quicksand_smb._files import (
            FILE_OPEN,
            FILE_OVERWRITE,
            FILE_SUPERSEDE,
            HandleManager,
            OpenFileBudget,
            handle_create,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_ACCESS_DENIED

        fifo_path = tmp_path / "trap.fifo"
        os.mkfifo(fifo_path)
        reg_file = tmp_path / "decoy.txt"
        reg_file.write_text("ok")

        budget = OpenFileBudget(limit=4)
        hm = HandleManager(fd_budget=budget)

        def _make_create(name: str, disposition: int) -> SMBRequest:
            name_bytes = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0xC0000000,
                    0,
                    7,
                    disposition,
                    0,
                    64 + 56,
                    len(name_bytes),
                    0,
                    0,
                )
                + name_bytes
            )
            return SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body)

        try:
            for disp in (FILE_OPEN, FILE_OVERWRITE, FILE_SUPERSEDE):
                resp = handle_create(
                    _make_create("trap.fifo", disp), tmp_path, False, hm, tree_id=1
                )
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_ACCESS_DENIED
                assert budget.in_use == 0

            # Simulate TOCTOU where stat() sees a regular file but os.open() hits the FIFO:
            # O_NONBLOCK + fstat() must still reject it immediately without hanging.
            reg_stat = os.stat(reg_file)
            with patch("quicksand_smb._files.os.stat", return_value=reg_stat):
                resp = handle_create(
                    _make_create("trap.fifo", FILE_OPEN), tmp_path, False, hm, tree_id=1
                )
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_ACCESS_DENIED
                assert budget.in_use == 0
        finally:
            hm.close_all()
        assert budget.in_use == 0

    def test_session_tree_table_bounded(self, tmp_path):
        """Per-session tree_map enforces max_trees across share and IPC$ connects."""
        from quicksand_smb import SMBSession, _dispatch
        from quicksand_smb._config import ShareConfig, SMBConfig
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS

        config = SMBConfig(shares={"SHARE": ShareConfig(host_path=str(tmp_path), readonly=True)})
        session = SMBSession(config=config, max_trees=3)

        def _tree_connect(unc: str) -> tuple[int, int]:
            path_bytes = unc.encode("utf-16-le")
            hdr = _smb_header(Command.TREE_CONNECT)
            body = struct.pack("<HHHH", 9, 0, 64 + 8, len(path_bytes)) + path_bytes
            req = SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body)
            resp = _dispatch(session, req)
            status = struct.unpack_from("<I", resp, 8)[0]
            tree_id = struct.unpack_from("<I", resp, 36)[0]
            return status, tree_id

        try:
            s1, _ = _tree_connect(r"\\10.0.2.100\IPC$")
            s2, tid2 = _tree_connect(r"\\10.0.2.100\SHARE")
            s3, _ = _tree_connect(r"\\10.0.2.100\SHARE")
            assert (s1, s2, s3) == (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS)
            assert len(session.tree_map) == 3

            # Fourth tree connect hits max_trees (both share and IPC$).
            s4, _ = _tree_connect(r"\\10.0.2.100\SHARE")
            s5, _ = _tree_connect(r"\\10.0.2.100\IPC$")
            assert s4 == STATUS_INSUFFICIENT_RESOURCES
            assert s5 == STATUS_INSUFFICIENT_RESOURCES
            assert len(session.tree_map) == 3

            # Disconnecting one tree frees a slot.
            disc_hdr = struct.pack(
                "<4sHHIHHIIQIIQ16s",
                SMB2_MAGIC,
                64,
                0,
                0,
                Command.TREE_DISCONNECT,
                1,
                0,
                0,
                99,
                0,
                tid2,
                1,
                b"\x00" * 16,
            )
            disc_body = struct.pack("<HH", 4, 0)
            disc_resp = _dispatch(
                session,
                SMBRequest(
                    header=parse_header(disc_hdr), payload=disc_body, raw=disc_hdr + disc_body
                ),
            )
            assert struct.unpack_from("<I", disc_resp, 8)[0] == STATUS_SUCCESS
            assert len(session.tree_map) == 2

            s6, _ = _tree_connect(r"\\10.0.2.100\SHARE")
            assert s6 == STATUS_SUCCESS
            assert len(session.tree_map) == 3
        finally:
            session.handles.close_all()

    def test_per_server_fd_budget_isolates_sandboxes_and_tracks_live_rlimit(self):
        """Per-sandbox child budgets share a global cap without cross-sandbox starvation."""
        from quicksand_smb._files import OpenFileBudget

        live_limit = [4]
        parent = OpenFileBudget(limit_fn=lambda: live_limit[0])
        server_a = OpenFileBudget(limit=2, parent=parent)
        server_b = OpenFileBudget(limit=2, parent=parent)

        assert parent.limit == 4
        assert server_a.acquire()
        assert server_a.acquire()
        # Server A hit its own cap (2) — cannot steal Server B's headroom.
        assert not server_a.acquire()
        assert parent.in_use == 2

        # Server B can still acquire its own slots.
        assert server_b.acquire()
        assert server_b.acquire()
        assert parent.in_use == 4

        # Raising the underlying dynamic limit immediately takes effect without restart.
        live_limit[0] = 6
        assert parent.limit == 6
        server_c = OpenFileBudget(limit=2, parent=parent)
        assert server_c.acquire()
        assert parent.in_use == 5

        server_a.release()
        server_a.release()
        server_b.release()
        server_b.release()
        server_c.release()
        assert server_a.in_use == 0
        assert server_b.in_use == 0
        assert server_c.in_use == 0
        assert parent.in_use == 0

    def test_compound_preflight_rejects_mutating_write_and_close_before_dispatch(self, tmp_path):
        """Over-budget compound WRITE and CLOSE fail before mutating state."""
        from quicksand_smb import _serve_loop
        from quicksand_smb._config import ShareConfig, SMBConfig
        from quicksand_smb._files import FILE_OPEN, OpenFileBudget
        from quicksand_smb._protocol import ERROR_RESPONSE_SIZE, split_compound
        from quicksand_smb._status import STATUS_INSUFFICIENT_RESOURCES, STATUS_SUCCESS

        target = tmp_path / "keep.txt"
        target.write_bytes(b"original")
        config = SMBConfig(shares={"SHARE": ShareConfig(host_path=str(tmp_path), readonly=False)})

        def _hdr(
            cmd: int,
            *,
            msg_id: int,
            next_cmd: int = 0,
            flags: int = 0,
            tree_id: int = 0,
        ) -> bytes:
            return struct.pack(
                "<4sHHIHHIIQIIQ16s",
                SMB2_MAGIC,
                64,
                0,
                0,
                cmd,
                1,
                flags,
                next_cmd,
                msg_id,
                0,
                tree_id,
                1,
                b"\x00" * 16,
            )

        def _pad8(msg: bytes) -> bytes:
            pad = (-len(msg)) & 7
            return msg + (b"\x00" * pad)

        def _chain(msgs: list[bytes]) -> bytes:
            out = bytearray()
            for idx, msg in enumerate(msgs):
                if idx < len(msgs) - 1:
                    padded = bytearray(_pad8(msg))
                    struct.pack_into("<I", padded, 20, len(padded))
                    out.extend(padded)
                else:
                    out.extend(msg)
            return bytes(out)

        unc = r"\\10.0.2.100\SHARE".encode("utf-16-le")
        tc_msg = (
            _hdr(Command.TREE_CONNECT, msg_id=1)
            + struct.pack("<HHHH", 9, 0, 64 + 8, len(unc))
            + unc
        )
        name_bytes = "keep.txt".encode("utf-16-le")
        create_body = (
            struct.pack(
                "<HBBIqQIIIIIHHII",
                57,
                0,
                0,
                0,
                0,
                0,
                0xC0000000,
                0,
                7,
                FILE_OPEN,
                0,
                64 + 56,
                len(name_bytes),
                0,
                0,
            )
            + name_bytes
        )
        create_msg = _hdr(Command.CREATE, msg_id=2, flags=0x04, tree_id=0xFFFFFFFF) + create_body
        echo_msg = _hdr(Command.ECHO, msg_id=10) + struct.pack("<HH", 4, 0)
        write_payload = b"MUTATED!"
        write_body = (
            struct.pack(
                "<HHIQ16sIIHHI",
                49,
                64 + 48,
                len(write_payload),
                0,
                b"\x00" * 16,
                0,
                0,
                0,
                0,
                0,
            )
            + write_payload
        )
        close_body = struct.pack("<HHI16s", 24, 0, 0, b"\x00" * 16)
        read_body_tpl = struct.pack("<HBBIQ16sIIIHH", 49, 0, 0, 8, 0, b"\x00" * 16, 0, 0, 0, 0, 0)

        frames_out: list[bytes] = []
        step = [0]
        captured_fid = [b"\x00" * 16]
        captured_tid = [0]

        def _read_fn() -> bytes:
            s = step[0]
            step[0] += 1
            if s == 0:
                return _chain([tc_msg, create_msg])
            if s == 1:
                fid = captured_fid[0]
                tid = captured_tid[0]
                wb = write_body[:16] + fid + write_body[32:]
                cb = close_body[:8] + fid
                w_msg = _hdr(Command.WRITE, msg_id=12, tree_id=tid) + wb
                c_msg = _hdr(Command.CLOSE, msg_id=13, tree_id=tid) + cb
                # With max_response_size = 4 * 72 = 288:
                # ECHO(0) -> 72 padded, ECHO(1) -> 72 padded, leaving avail == 72 for WRITE (80)
                # and avail == 72 for CLOSE (124). Both must fail preflight BEFORE _dispatch.
                return _chain([echo_msg, echo_msg, w_msg, c_msg])
            if s == 2:
                fid = captured_fid[0]
                tid = captured_tid[0]
                rb = read_body_tpl[:16] + fid + read_body_tpl[32:]
                return _hdr(Command.READ, msg_id=14, tree_id=tid) + rb
            raise EOFError

        def _write_fn(data: bytes) -> None:
            frames_out.append(data)
            if len(frames_out) == 1:
                parts = split_compound(data)
                captured_tid[0] = struct.unpack_from("<I", parts[0], 36)[0]
                captured_fid[0] = parts[1][64 + 64 : 64 + 80]

        budget = OpenFileBudget(limit=4)
        _serve_loop(
            _read_fn,
            _write_fn,
            config,
            fd_budget=budget,
            max_response_size=4 * ERROR_RESPONSE_SIZE,  # 288 bytes
        )

        assert len(frames_out) == 3
        frame2_parts = split_compound(frames_out[1])
        assert len(frame2_parts) == 4
        assert struct.unpack_from("<I", frame2_parts[0], 8)[0] == STATUS_SUCCESS
        assert struct.unpack_from("<I", frame2_parts[1], 8)[0] == STATUS_SUCCESS
        assert struct.unpack_from("<I", frame2_parts[2], 8)[0] == STATUS_INSUFFICIENT_RESOURCES
        assert struct.unpack_from("<I", frame2_parts[3], 8)[0] == STATUS_INSUFFICIENT_RESOURCES

        # Frame 3 READ on the SAME handle must succeed and return the unmodified bytes
        # (proving CLOSE did not close the handle and WRITE did not overwrite the file).
        assert struct.unpack_from("<I", frames_out[2], 8)[0] == STATUS_SUCCESS
        assert frames_out[2][64 + 16 :] == b"original"
        assert target.read_bytes() == b"original"
        assert budget.in_use == 0

    def test_query_info_preflight_uses_output_buffer_length_at_offset_4(self):
        """_max_expected_response_size reads QUERY_INFO OutputBufferLength at payload offset 4."""
        from quicksand_smb import _max_expected_response_size
        from quicksand_smb._protocol import SMB2_HEADER_SIZE, SMBRequest, parse_header

        hdr = _smb_header(Command.QUERY_INFO)
        # StructureSize(41), InfoType(1), FileInfoClass(4), OutputBufferLength(4096),
        # InputBufferOffset(0), Reserved(0), InputBufferLength(0), ...
        payload = struct.pack("<HBBIHHIII16s", 41, 1, 4, 4096, 0, 0, 0, 0, 0, b"\x00" * 16)
        req = SMBRequest(header=parse_header(hdr), payload=payload, raw=hdr + payload)

        assert _max_expected_response_size(req, pad_to_8=False) == SMB2_HEADER_SIZE + 8 + 4096

    def test_directory_enumeration_mid_scan_oserror_returns_error_not_eof(self, tmp_path):
        """Mid-scan scandir OSError returns an SMB error, frees fd_budget, and avoids EOF."""
        import errno as errno_mod

        from quicksand_smb._files import HandleInfo, HandleManager, OpenFileBudget
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_ID_BOTH_DIRECTORY_INFORMATION,
            SMB2_RESTART_SCANS,
            handle_query_directory,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_UNSUCCESSFUL

        (tmp_path / "good.txt").write_text("hi")

        class _FailingScandir:
            def __init__(self, err_no: int) -> None:
                self._real = os.scandir(str(tmp_path))
                self._yielded = 0
                self._err_no = err_no
                self.closed = False

            def __iter__(self):
                return self

            def __next__(self):
                if self._yielded == 0:
                    self._yielded += 1
                    return next(self._real)
                raise OSError(self._err_no, "simulated directory read failure")

            def close(self) -> None:
                self.closed = True
                self._real.close()

        budget = OpenFileBudget(limit=2)
        hm = HandleManager(fd_budget=budget)
        fid = hm.allocate(HandleInfo(fd=-1, path=tmp_path, is_dir=True, tree_id=1, readonly=True))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": True}}
        tree_map = {1: "SHARE"}

        def _make_qdir(flags: int = 0) -> SMBRequest:
            hdr = _smb_header(Command.QUERY_DIRECTORY)
            body = struct.pack(
                "<HBBI16sHHI",
                33,
                FILE_ID_BOTH_DIRECTORY_INFORMATION,
                flags,
                0,
                fid,
                64 + 32,
                0,
                65536,
            )
            return SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body)

        try:
            failing_eio = _FailingScandir(errno_mod.EIO)
            with patch("quicksand_smb._query.os.scandir", return_value=failing_eio):
                resp = handle_query_directory(_make_qdir(), hm, shares, tree_map)
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_UNSUCCESSFUL
            assert failing_eio.closed
            assert budget.in_use == 0

            # Subsequent call without SMB2_RESTART_SCANS must keep reporting the error,
            # NOT STATUS_NO_MORE_FILES.
            resp2 = handle_query_directory(_make_qdir(), hm, shares, tree_map)
            assert struct.unpack_from("<I", resp2, 8)[0] == STATUS_UNSUCCESSFUL

            # Restart with EACCES maps to STATUS_ACCESS_DENIED and releases fd_budget.
            failing_eacces = _FailingScandir(errno_mod.EACCES)
            with patch("quicksand_smb._query.os.scandir", return_value=failing_eacces):
                resp3 = handle_query_directory(
                    _make_qdir(flags=SMB2_RESTART_SCANS), hm, shares, tree_map
                )
            assert struct.unpack_from("<I", resp3, 8)[0] == STATUS_ACCESS_DENIED
            assert failing_eacces.closed
            assert budget.in_use == 0
        finally:
            hm.close_all()
        assert budget.in_use == 0

    def test_serve_loop_skips_frame_hex_when_debug_disabled(self, tmp_path):
        """_serve_loop avoids hex-encoding raw SMB frames when DEBUG logging is disabled."""
        import logging

        import quicksand_smb
        from quicksand_smb import _serve_loop
        from quicksand_smb._config import SMBConfig

        class _NoHexBytes(bytes):
            def hex(self, *args, **kwargs):
                raise AssertionError("raw.hex() must not be called when DEBUG logging is off")

        echo_frame = _NoHexBytes(_smb_header(Command.ECHO) + struct.pack("<HH", 4, 0))
        sent = [False]

        def _read_fn() -> bytes:
            if sent[0]:
                raise EOFError
            sent[0] = True
            return echo_frame

        responses: list[bytes] = []
        old_level = quicksand_smb.logger.level
        quicksand_smb.logger.setLevel(logging.WARNING)
        try:
            _serve_loop(_read_fn, responses.append, SMBConfig(shares={}))
        finally:
            quicksand_smb.logger.setLevel(old_level)

        assert len(responses) == 1

    def test_readonly_file_open_if_toctou_does_not_create_host_file(self, tmp_path):
        """FILE_OPEN_IF on a read-only share never passes O_CREAT if target vanishes post-stat."""
        from quicksand_smb._files import FILE_OPEN_IF, HandleManager, OpenFileBudget, handle_create
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_ACCESS_DENIED

        target = tmp_path / "vanish.txt"
        target.write_text("before")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=4))

        name_bytes = "vanish.txt".encode("utf-16-le")
        hdr = _smb_header(Command.CREATE)
        body = (
            struct.pack(
                "<HBBIqQIIIIIHHII",
                57,
                0,
                0,
                0,
                0,
                0,
                0x00120089,  # FILE_GENERIC_READ
                0,
                0,
                FILE_OPEN_IF,
                0,
                64 + 56,
                len(name_bytes),
                0,
                0,
            )
            + name_bytes
        )
        req = SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body)

        real_open = os.open
        seen_flags: list[int] = []

        def _vanishing_open(path: str, flags: int, mode: int = 0o777):
            seen_flags.append(flags)
            # Simulate host deleting the file between stat() and os.open().
            target.unlink(missing_ok=True)
            return real_open(path, flags, mode)

        try:
            with patch("quicksand_smb._files.os.open", side_effect=_vanishing_open):
                resp = handle_create(req, tmp_path, True, hm, 1)
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_ACCESS_DENIED
            assert seen_flags and (seen_flags[0] & os.O_CREAT) == 0
            assert not target.exists()
            assert hm.fd_budget.in_use == 0
        finally:
            hm.close_all()

    def test_fd_budget_does_not_mutate_rlimit_and_respects_low_hard_limit(self):
        """create_server_fd_budget never mutates RLIMIT_NOFILE and caps budgets <= 50% of soft."""
        resource = pytest.importorskip("resource")

        from quicksand_smb._files import (
            _default_max_open_fds,
            _default_server_max_open_fds,
            create_server_fd_budget,
        )

        with (
            patch.object(resource, "setrlimit", side_effect=AssertionError("must not mutate")),
            patch.object(resource, "getrlimit", return_value=(32, 32)),
        ):
            budget = create_server_fd_budget()
            assert _default_max_open_fds() == 16
            assert _default_server_max_open_fds() == 8
            assert budget.limit == 8

        with patch.object(resource, "getrlimit", return_value=(8, 8)):
            assert _default_max_open_fds() == 4
            assert _default_server_max_open_fds() == 2

        with patch.object(resource, "getrlimit", return_value=(256, 4096)):
            assert _default_max_open_fds() == 128
            assert _default_server_max_open_fds() == 64

    def test_stop_shares_overall_worker_join_deadline(self):
        """QuicksandSMBTCPServer.stop() bounds total worker joins to one shared 2s deadline."""
        import threading
        from typing import cast

        srv = QuicksandSMBTCPServer()
        recorded_timeouts: list[float | None] = []
        clock = [100.0]

        class _SlowWorker:
            def join(self, timeout: float | None = None) -> None:
                recorded_timeouts.append(timeout)
                # Simulate each join consuming 0.9s up to the requested timeout.
                if timeout is not None:
                    clock[0] += min(timeout, 0.9)

            def is_alive(self) -> bool:
                return False

        srv._conn_threads = {cast(threading.Thread, _SlowWorker()) for _ in range(5)}

        with patch("quicksand_core.host.smb.time.monotonic", side_effect=lambda: clock[0]):
            srv.stop()

        # Total elapsed budget across all 5 workers must not exceed 2.0s (instead of 5 x 2.0s).
        assert len(recorded_timeouts) == 3
        assert recorded_timeouts[0] == pytest.approx(2.0, abs=1e-6)
        assert recorded_timeouts[1] == pytest.approx(1.1, abs=1e-6)
        assert recorded_timeouts[2] == pytest.approx(0.2, abs=1e-6)
        assert clock[0] - 100.0 == pytest.approx(2.0, abs=1e-6)

    def test_tcp_server_honors_exclude_ports(self):
        """QuicksandSMBTCPServer skips excluded ephemeral ports during bind."""
        # Bind a dummy probe just to grab a concrete port number, then close and exclude it,
        # and stub getsockname on the first attempt to return the excluded port.
        srv = QuicksandSMBTCPServer(exclude_ports={44444})
        real_socket = socket.socket
        attempts = [0]

        class _ProxySock:
            def __init__(self, inner: socket.socket, fake_port: int | None) -> None:
                self._inner = inner
                self._fake_port = fake_port

            def setsockopt(self, *args, **kwargs):
                return self._inner.setsockopt(*args, **kwargs)

            def bind(self, addr):
                return self._inner.bind(addr)

            def getsockname(self):
                host, port = self._inner.getsockname()
                return (host, self._fake_port if self._fake_port is not None else port)

            def listen(self, *args):
                return self._inner.listen(*args)

            def close(self):
                return self._inner.close()

        def _make_sock(*args, **kwargs):
            attempts[0] += 1
            inner = real_socket(*args, **kwargs)
            return _ProxySock(inner, 44444 if attempts[0] == 1 else None)

        with patch("quicksand_core.host.smb.socket.socket", side_effect=_make_sock):
            sock = srv._bind_server_socket()
        try:
            assert attempts[0] == 2
            assert srv.port != 44444
            assert srv.port > 0
        finally:
            sock.close()

    @pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX test")
    def test_unix_server_cleans_up_temp_dir_on_chmod_failure(self, tmp_path):
        """QuicksandSMBUnixServer removes its mkdtemp dirs if chmod fails during start()."""
        created_dir = tmp_path / "qs-smb-fail"
        created_dir.mkdir()
        srv = QuicksandSMBUnixServer()
        with (
            patch("quicksand_core.host.smb.tempfile.mkdtemp", return_value=str(created_dir)),
            patch("quicksand_core.host.smb.os.chmod", side_effect=OSError("chmod failed")),
            pytest.raises(OSError, match="chmod failed"),
        ):
            srv._prepare_socket_dir()
        assert not created_dir.exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX subprocess test")
    def test_unix_server_runs_in_isolated_child_process_and_serves_smb(self, tmp_path):
        """QuicksandSMBUnixServer runs in a dedicated child process on a mode-0600 Unix socket."""
        srv = QuicksandSMBUnixServer()
        srv.start()
        try:
            assert srv.pid is not None
            assert srv.pid != os.getpid()
            assert srv.socket_path is not None
            assert srv.socket_path.exists()
            assert (srv.socket_path.stat().st_mode & 0o777) == 0o600

            share_name = srv.add_share(tmp_path, readonly=False)
            assert share_name.startswith("QUICKSAND_")

            # Send a real SMB2 NEGOTIATE frame over the Unix socket and verify response.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5.0)
                client.connect(str(srv.socket_path))
                neg_body = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"\x00" * 16, 0) + struct.pack(
                    "<H", 0x0300
                )
                frame = _smb_header(Command.NEGOTIATE) + neg_body
                client.sendall(struct.pack(">I", len(frame)) + frame)
                hdr4 = client.recv(4)
                assert len(hdr4) == 4
                resp_len = struct.unpack(">I", hdr4)[0]
                resp = b""
                while len(resp) < resp_len:
                    chunk = client.recv(resp_len - len(resp))
                    assert chunk
                    resp += chunk
                assert resp[:4] == b"\xfeSMB"
                assert struct.unpack_from("<I", resp, 8)[0] == 0  # STATUS_SUCCESS

            sock_path = srv.socket_path
            sock_dir = srv._socket_dir
            cfg_dir = srv._temp_dir
        finally:
            srv.stop()

        assert srv.pid is None
        assert srv.socket_path is None
        assert sock_path is not None and not sock_path.exists()
        assert sock_dir is not None and not sock_dir.exists()
        assert cfg_dir is not None and not cfg_dir.exists()

    def test_stop_does_not_block_on_stalled_worker_holding_config_lock(self):
        """QuicksandSMBTCPServer.stop() stays bounded when a real worker holds config_lock."""
        import threading
        import time

        from quicksand_smb import config_lock

        srv = QuicksandSMBTCPServer()
        lock_acquired = threading.Event()
        release_worker = threading.Event()

        def _stalled_serve_socket(_conn, _config, *, config_path=None, **_kwargs) -> None:
            with config_lock(config_path):
                lock_acquired.set()
                release_worker.wait(timeout=10.0)

        with patch("quicksand_smb.serve_socket", side_effect=_stalled_serve_socket):
            srv.start()
            cfg_path = srv._config_path
            temp_dir = srv._temp_dir
            assert cfg_path is not None and temp_dir is not None

            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0):
                assert lock_acquired.wait(timeout=2.0)

            t0 = time.monotonic()
            srv.stop()
            elapsed = time.monotonic() - t0

        # stop() must return shortly after the 2s worker-join deadline rather
        # than deadlocking on config_lock(cfg_path).
        assert elapsed < 4.5
        assert srv.port == 0
        assert srv._deferred_cleanup is True
        assert temp_dir.exists()

        # A second stop() while the stalled worker is still alive must not
        # overwrite the deferred temp directory or leak it.
        srv.stop()
        assert srv._deferred_cleanup is True
        assert temp_dir.exists()

        # Restarting and stopping a new generation while the old worker is
        # still alive must clean up the new generation independently without
        # losing track of the original generation's deferred temp directory.
        srv.start()
        temp_dir2 = srv._temp_dir
        assert temp_dir2 is not None and temp_dir2 != temp_dir
        srv.stop()
        assert not temp_dir2.exists()
        assert srv._deferred_cleanup is True
        assert temp_dir.exists()

        # Releasing the worker triggers deferred cleanup inside _serve's finally block.
        release_worker.set()
        deadline = time.monotonic() + 2.0
        while temp_dir.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not temp_dir.exists()
        assert srv._deferred_cleanup is False

    def test_handle_write_access_enforced_across_create_write_and_set_info(self, tmp_path):
        """Read-only handles on writable shares cannot write, truncate, or gain write on rename."""
        from quicksand_smb._files import (
            DELETE,
            FILE_OPEN,
            FILE_OVERWRITE,
            FILE_OVERWRITE_IF,
            FILE_READ_DATA,
            FILE_SUPERSEDE,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_ALLOCATION_INFORMATION,
            FILE_END_OF_FILE_INFORMATION,
            FILE_RENAME_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_set_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "data.txt"
        target.write_bytes(b"hello world")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}

        def _create(name: str, access: int, disp: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disp,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack(
                    "<HHIQ16sIIHHI",
                    49,
                    64 + 48,
                    len(data),
                    0,
                    fid,
                    0,
                    0,
                    0,
                    0,
                    0,
                )
                + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body), hm
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _set_info(fid: bytes, info_class: int, buf: bytes) -> int:
            hdr = _smb_header(Command.SET_INFO)
            body = (
                struct.pack(
                    "<HBBIHHII",
                    33,
                    SMB2_0_INFO_FILE,
                    info_class,
                    len(buf),
                    64 + 32,
                    0,
                    0,
                    0,
                )[:16]
                + fid
                + buf
            )
            resp = handle_set_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        try:
            # 1. FILE_OVERWRITE / FILE_OVERWRITE_IF / FILE_SUPERSEDE without write/DELETE denied.
            for disp in (FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE):
                r = _create("data.txt", FILE_READ_DATA, disp)
                assert struct.unpack_from("<I", r, 8)[0] == STATUS_ACCESS_DENIED
            assert target.read_bytes() == b"hello world"

            # 2. Read-only handle (FILE_READ_DATA | DELETE) rejects WRITE, EOF, ALLOCATION.
            r_ro = _create("data.txt", FILE_READ_DATA | DELETE, FILE_OPEN)
            assert struct.unpack_from("<I", r_ro, 8)[0] == STATUS_SUCCESS
            fid_ro = r_ro[64 + 64 : 64 + 80]

            assert _write(fid_ro, b"X") == STATUS_ACCESS_DENIED
            assert _set_info(fid_ro, FILE_END_OF_FILE_INFORMATION, struct.pack("<Q", 0)) == (
                STATUS_ACCESS_DENIED
            )
            assert _set_info(fid_ro, FILE_ALLOCATION_INFORMATION, struct.pack("<Q", 0)) == (
                STATUS_ACCESS_DENIED
            )
            assert target.read_bytes() == b"hello world"

            # 3. Renaming a read-only handle must keep it read-only (no O_RDWR escalation).
            new_name_b = "renamed.txt".encode("utf-16-le")
            rename_buf = struct.pack("<B7xQI", 1, 0, len(new_name_b)) + new_name_b
            assert _set_info(fid_ro, FILE_RENAME_INFORMATION, rename_buf) == STATUS_SUCCESS
            assert (tmp_path / "renamed.txt").read_bytes() == b"hello world"
            assert _write(fid_ro, b"Y") == STATUS_ACCESS_DENIED
            assert (tmp_path / "renamed.txt").read_bytes() == b"hello world"

            # 4. FILE_SUPERSEDE with DELETE-only truncates, then drops fd back to O_RDONLY.
            r_sup = _create("renamed.txt", DELETE, FILE_SUPERSEDE)
            assert struct.unpack_from("<I", r_sup, 8)[0] == STATUS_SUCCESS
            fid_sup = r_sup[64 + 64 : 64 + 80]
            assert (tmp_path / "renamed.txt").read_bytes() == b""
            assert _write(fid_sup, b"Z") == STATUS_ACCESS_DENIED
            assert (tmp_path / "renamed.txt").read_bytes() == b""
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_maximum_allowed_falls_back_to_readonly_on_non_writable_host_file(self, tmp_path):
        """MAXIMUM_ALLOWED on FILE_OPEN falls back to O_RDONLY (can_write=False) on EACCES."""
        import errno

        from quicksand_smb._files import (
            FILE_OPEN,
            FILE_OPEN_IF,
            FILE_WRITE_DATA,
            MAXIMUM_ALLOWED,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_END_OF_FILE_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_set_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "ro-host.txt"
        target.write_bytes(b"read-only content")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}
        real_open = os.open

        def _deny_write_open(path: str, flags: int, mode: int = 0o777):
            # Simulate a read-only host file: both O_RDWR and O_WRONLY fail with EACCES.
            if flags & (os.O_RDWR | os.O_WRONLY):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, mode)

        def _create(name: str, access: int, disp: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disp,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        try:
            with patch("quicksand_smb._files.os.open", side_effect=_deny_write_open):
                # 1. MAXIMUM_ALLOWED + FILE_OPEN falls back to O_RDONLY with can_write=False.
                resp = _create("ro-host.txt", MAXIMUM_ALLOWED, FILE_OPEN)
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
                fid = resp[64 + 64 : 64 + 80]

                # READ succeeds.
                read_hdr = _smb_header(Command.READ)
                read_body = (
                    struct.pack("<HBBIQ", 49, 0, 0, 64, 0)
                    + fid
                    + struct.pack("<IIIHH", 0, 0, 0, 0, 0)
                )
                read_resp = handle_read(
                    SMBRequest(
                        header=parse_header(read_hdr), payload=read_body, raw=read_hdr + read_body
                    ),
                    hm,
                )
                assert struct.unpack_from("<I", read_resp, 8)[0] == STATUS_SUCCESS
                assert b"read-only content" in read_resp

                # WRITE and SET_INFO(EOF) remain denied because can_write=False.
                write_hdr = _smb_header(Command.WRITE)
                write_body = (
                    struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, 1, 0, fid, 0, 0, 0, 0, 0) + b"X"
                )
                write_resp = handle_write(
                    SMBRequest(
                        header=parse_header(write_hdr),
                        payload=write_body,
                        raw=write_hdr + write_body,
                    ),
                    hm,
                )
                assert struct.unpack_from("<I", write_resp, 8)[0] == STATUS_ACCESS_DENIED

                eof_buf = struct.pack("<Q", 0)
                set_hdr = _smb_header(Command.SET_INFO)
                set_body = (
                    struct.pack(
                        "<HBBIHHII",
                        33,
                        SMB2_0_INFO_FILE,
                        FILE_END_OF_FILE_INFORMATION,
                        len(eof_buf),
                        64 + 32,
                        0,
                        0,
                        0,
                    )[:16]
                    + fid
                    + eof_buf
                )
                set_resp = handle_set_info(
                    SMBRequest(
                        header=parse_header(set_hdr), payload=set_body, raw=set_hdr + set_body
                    ),
                    hm,
                    shares,
                    tree_map,
                )
                assert struct.unpack_from("<I", set_resp, 8)[0] == STATUS_ACCESS_DENIED

                # 2. Explicit FILE_WRITE_DATA | MAXIMUM_ALLOWED does NOT fall back to O_RDONLY.
                resp_explicit = _create("ro-host.txt", FILE_WRITE_DATA | MAXIMUM_ALLOWED, FILE_OPEN)
                assert struct.unpack_from("<I", resp_explicit, 8)[0] == STATUS_ACCESS_DENIED

                # 3. FILE_OPEN_IF on missing file when O_RDWR|O_CREAT hits EACCES
                # returns STATUS_ACCESS_DENIED.
                resp_missing = _create("cannot-create.txt", MAXIMUM_ALLOWED, FILE_OPEN_IF)
                assert struct.unpack_from("<I", resp_missing, 8)[0] == STATUS_ACCESS_DENIED
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_maximum_allowed_falls_back_to_write_only_on_write_only_host_file(self, tmp_path):
        """MAXIMUM_ALLOWED opens a write-only host file via O_WRONLY; writes pass, reads fail."""
        import errno

        from quicksand_smb._files import (
            FILE_OPEN,
            FILE_READ_DATA,
            MAXIMUM_ALLOWED,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "wo-host.txt"
        target.write_bytes(b"initial")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        real_open = os.open

        # Use real mode 0o200 on non-root POSIX; simulate EACCES on O_RDWR/O_RDONLY
        # under root or Windows where chmod(0o200) does not restrict owner reads.
        use_real_chmod = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0
        if use_real_chmod:
            target.chmod(0o200)

        def _deny_read_open(path: str, flags: int, mode: int = 0o777):
            # Avoid os.O_ACCMODE, which is not defined on Windows Python.
            accmode = flags & (os.O_WRONLY | os.O_RDWR)
            if accmode in (os.O_RDWR, os.O_RDONLY):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, mode)

        def _create(name: str, access: int, disp: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disp,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        modes = [True, False] if use_real_chmod else [False]
        try:
            for use_chmod_mode in modes:
                if use_chmod_mode:
                    target.chmod(0o200)
                else:
                    target.chmod(0o600)
                patch_ctx = (
                    contextlib.nullcontext()
                    if use_chmod_mode
                    else patch("quicksand_smb._files.os.open", side_effect=_deny_read_open)
                )
                with patch_ctx:
                    # 1. MAXIMUM_ALLOWED-only open falls back to O_WRONLY.
                    resp = _create("wo-host.txt", MAXIMUM_ALLOWED, FILE_OPEN)
                    assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
                    fid = resp[64 + 64 : 64 + 80]
                    info = hm.get(fid)
                    assert info is not None
                    assert info.can_read is False
                    assert info.can_write is True
                    assert info.can_append is True

                    # WRITE succeeds.
                    write_hdr = _smb_header(Command.WRITE)
                    write_body = (
                        struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, 4, 0, fid, 0, 0, 0, 0, 0)
                        + b"DONE"
                    )
                    write_resp = handle_write(
                        SMBRequest(
                            header=parse_header(write_hdr),
                            payload=write_body,
                            raw=write_hdr + write_body,
                        ),
                        hm,
                    )
                    assert struct.unpack_from("<I", write_resp, 8)[0] == STATUS_SUCCESS

                    # READ is denied because only write access was granted.
                    read_hdr = _smb_header(Command.READ)
                    read_body = (
                        struct.pack("<HBBIQ", 49, 0, 0, 64, 0)
                        + fid
                        + struct.pack("<IIIHH", 0, 0, 0, 0, 0)
                    )
                    read_resp = handle_read(
                        SMBRequest(
                            header=parse_header(read_hdr),
                            payload=read_body,
                            raw=read_hdr + read_body,
                        ),
                        hm,
                    )
                    assert struct.unpack_from("<I", read_resp, 8)[0] == STATUS_ACCESS_DENIED

                    # 2. Explicit FILE_READ_DATA | MAXIMUM_ALLOWED fails closed.
                    resp_explicit_read = _create(
                        "wo-host.txt", FILE_READ_DATA | MAXIMUM_ALLOWED, FILE_OPEN
                    )
                    assert (
                        struct.unpack_from("<I", resp_explicit_read, 8)[0] == STATUS_ACCESS_DENIED
                    )
                hm.close_all()

            # 3. On Windows, renaming a write-only handle reopens it with O_WRONLY
            #    rather than O_RDWR so subsequent writes keep succeeding.
            target.chmod(0o600)
            from quicksand_smb._query import FILE_RENAME_INFORMATION, handle_set_info

            shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
            tree_map = {1: "SHARE"}
            with (
                patch("quicksand_smb._files.os.open", side_effect=_deny_read_open),
                patch("quicksand_smb._query.os.open", side_effect=_deny_read_open),
                patch("quicksand_smb._query.sys.platform", "win32"),
            ):
                resp = _create("wo-host.txt", MAXIMUM_ALLOWED, FILE_OPEN)
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
                fid = resp[64 + 64 : 64 + 80]

                new_name_utf16 = "wo-renamed.txt".encode("utf-16-le")
                rename_info = struct.pack("<B7xQI", 1, 0, len(new_name_utf16)) + new_name_utf16
                set_hdr = _smb_header(Command.SET_INFO)
                set_body = (
                    struct.pack(
                        "<HBBIHHI16s",
                        33,
                        1,
                        FILE_RENAME_INFORMATION,
                        len(rename_info),
                        64 + 32,
                        0,
                        0,
                        fid,
                    )
                    + rename_info
                )
                set_resp = handle_set_info(
                    SMBRequest(
                        header=parse_header(set_hdr),
                        payload=set_body,
                        raw=set_hdr + set_body,
                    ),
                    hm,
                    shares,
                    tree_map,
                )
                assert struct.unpack_from("<I", set_resp, 8)[0] == STATUS_SUCCESS
                info = hm.get(fid)
                assert info is not None and info.fd >= 0

                write_hdr = _smb_header(Command.WRITE)
                write_body = (
                    struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, 4, 0, fid, 0, 0, 0, 0, 0) + b"WIN!"
                )
                write_resp = handle_write(
                    SMBRequest(
                        header=parse_header(write_hdr),
                        payload=write_body,
                        raw=write_hdr + write_body,
                    ),
                    hm,
                )
                assert struct.unpack_from("<I", write_resp, 8)[0] == STATUS_SUCCESS
        finally:
            hm.close_all()
            if use_real_chmod:
                for p in (target, tmp_path / "wo-renamed.txt"):
                    if p.exists():
                        p.chmod(0o600)
        assert hm.fd_budget.in_use == 0
        assert (tmp_path / "wo-renamed.txt").read_bytes().startswith(b"WIN!")

    def test_file_supersede_delete_only_uses_single_open_and_enforces_rights(self, tmp_path):
        """DELETE-only FILE_SUPERSEDE never reopens after truncate and enforces handle rights."""
        import errno

        from quicksand_smb._files import (
            DELETE,
            FILE_APPEND_DATA,
            FILE_READ_DATA,
            FILE_SUPERSEDE,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_END_OF_FILE_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_set_info,
        )
        from quicksand_smb._status import (
            STATUS_ACCESS_DENIED,
            STATUS_SUCCESS,
            STATUS_TOO_MANY_OPENED_FILES,
        )

        target = tmp_path / "keep.txt"
        target.write_bytes(b"original-content")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}
        real_open = os.open

        def _create(name: str, access: int, disp: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disp,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _read(fid: bytes) -> int:
            hdr = _smb_header(Command.READ)
            body = (
                struct.pack("<HBBIQ", 49, 0, 0, 64, 0) + fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0)
            )
            resp = handle_read(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _set_eof(fid: bytes, size: int) -> int:
            eof_buf = struct.pack("<Q", size)
            hdr = _smb_header(Command.SET_INFO)
            body = (
                struct.pack(
                    "<HBBIHHII",
                    33,
                    SMB2_0_INFO_FILE,
                    FILE_END_OF_FILE_INFORMATION,
                    len(eof_buf),
                    64 + 32,
                    0,
                    0,
                    0,
                )[:16]
                + fid
                + eof_buf
            )
            resp = handle_set_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        try:
            # 1. If the single open hits EMFILE, original content is completely untouched.
            with patch(
                "quicksand_smb._files.os.open",
                side_effect=OSError(errno.EMFILE, "Too many open files"),
            ):
                r_emfile = _create("keep.txt", DELETE, FILE_SUPERSEDE)
                assert struct.unpack_from("<I", r_emfile, 8)[0] == STATUS_TOO_MANY_OPENED_FILES
            assert target.read_bytes() == b"original-content"

            # 2. DELETE-only FILE_SUPERSEDE opens once (never calls _reopen_regular_fd),
            #    truncates the file, and denies READ/WRITE/EOF on the handle.
            open_calls = 0

            def _counting_open(path: str, flags: int, mode: int = 0o777):
                nonlocal open_calls
                open_calls += 1
                return real_open(path, flags, mode)

            with (
                patch("quicksand_smb._files.os.open", side_effect=_counting_open),
                patch(
                    "quicksand_smb._files._reopen_regular_fd",
                    side_effect=AssertionError("FILE_SUPERSEDE must not reopen after truncate"),
                ),
            ):
                r_del = _create("keep.txt", DELETE, FILE_SUPERSEDE)
                assert struct.unpack_from("<I", r_del, 8)[0] == STATUS_SUCCESS
                assert open_calls == 1
                fid_del = r_del[64 + 64 : 64 + 80]
                info = hm.get(fid_del)
                assert info is not None
                assert info.can_read is False
                assert info.can_write is False
                assert info.can_append is False
                assert target.read_bytes() == b""
                assert _read(fid_del) == STATUS_ACCESS_DENIED
                assert _write(fid_del, b"x") == STATUS_ACCESS_DENIED
                assert _set_eof(fid_del, 10) == STATUS_ACCESS_DENIED

                # 3. DELETE | FILE_READ_DATA FILE_SUPERSEDE allows READ (EOF), denies WRITE/EOF.
                target.write_bytes(b"again")
                open_calls = 0
                r_dr = _create("keep.txt", DELETE | FILE_READ_DATA, FILE_SUPERSEDE)
                assert struct.unpack_from("<I", r_dr, 8)[0] == STATUS_SUCCESS
                assert open_calls == 1
                fid_dr = r_dr[64 + 64 : 64 + 80]
                assert target.read_bytes() == b""
                assert _write(fid_dr, b"x") == STATUS_ACCESS_DENIED
                assert _set_eof(fid_dr, 10) == STATUS_ACCESS_DENIED

                # 4. DELETE | FILE_APPEND_DATA FILE_SUPERSEDE opens once, appends, denies READ/EOF.
                target.write_bytes(b"before")
                open_calls = 0
                r_da = _create("keep.txt", DELETE | FILE_APPEND_DATA, FILE_SUPERSEDE)
                assert struct.unpack_from("<I", r_da, 8)[0] == STATUS_SUCCESS
                assert open_calls == 1
                fid_da = r_da[64 + 64 : 64 + 80]
                assert target.read_bytes() == b""
                assert _read(fid_da) == STATUS_ACCESS_DENIED
                assert _write(fid_da, b"app") == STATUS_SUCCESS
                assert _set_eof(fid_da, 0) == STATUS_ACCESS_DENIED
                assert target.read_bytes() == b"app"
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_explicit_write_only_and_append_only_use_o_wronly_and_deny_read(self, tmp_path):
        """Explicit write-only/append-only opens work on mode-0200 files and reject READ."""
        import errno

        from quicksand_smb._files import (
            FILE_APPEND_DATA,
            FILE_OPEN,
            FILE_OVERWRITE,
            FILE_WRITE_DATA,
            GENERIC_WRITE,
            MAXIMUM_ALLOWED,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "writeonly.txt"
        target.write_bytes(b"seed")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        real_open = os.open
        use_real_chmod = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0

        def _deny_read_open(path: str, flags: int, mode: int = 0o777):
            accmode = flags & (os.O_WRONLY | os.O_RDWR)
            if accmode in (os.O_RDWR, os.O_RDONLY):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, mode)

        def _create(name: str, access: int, disp: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disp,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _read(fid: bytes) -> int:
            hdr = _smb_header(Command.READ)
            body = (
                struct.pack("<HBBIQ", 49, 0, 0, 64, 0) + fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0)
            )
            resp = handle_read(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        modes = [True, False] if use_real_chmod else [False]
        try:
            for use_chmod_mode in modes:
                target.chmod(0o600)
                target.write_bytes(b"seed")
                if use_chmod_mode:
                    target.chmod(0o200)
                patch_ctx = (
                    contextlib.nullcontext()
                    if use_chmod_mode
                    else patch("quicksand_smb._files.os.open", side_effect=_deny_read_open)
                )
                with patch_ctx:
                    # 1. Explicit FILE_WRITE_DATA / GENERIC_WRITE open O_WRONLY (can_read=False).
                    for access in (FILE_WRITE_DATA, GENERIC_WRITE):
                        r_wo = _create("writeonly.txt", access, FILE_OPEN)
                        assert struct.unpack_from("<I", r_wo, 8)[0] == STATUS_SUCCESS
                        fid = r_wo[64 + 64 : 64 + 80]
                        info = hm.get(fid)
                        assert info is not None
                        assert info.can_read is False
                        assert info.can_write is True
                        assert _write(fid, b"ABCD") == STATUS_SUCCESS
                        assert _read(fid) == STATUS_ACCESS_DENIED

                    # 2. Explicit FILE_APPEND_DATA opens O_WRONLY|O_APPEND with can_read=False.
                    r_app = _create("writeonly.txt", FILE_APPEND_DATA, FILE_OPEN)
                    assert struct.unpack_from("<I", r_app, 8)[0] == STATUS_SUCCESS
                    fid_app = r_app[64 + 64 : 64 + 80]
                    info_app = hm.get(fid_app)
                    assert info_app is not None
                    assert info_app.can_read is False
                    assert info_app.can_write is False
                    assert info_app.can_append is True
                    assert _write(fid_app, b"!END") == STATUS_SUCCESS
                    assert _read(fid_app) == STATUS_ACCESS_DENIED

                    # 3. FILE_WRITE_DATA | MAXIMUM_ALLOWED and MAXIMUM_ALLOWED + FILE_OVERWRITE
                    #    fall back from O_RDWR to O_WRONLY on write-only host files.
                    r_wm = _create("writeonly.txt", FILE_WRITE_DATA | MAXIMUM_ALLOWED, FILE_OPEN)
                    assert struct.unpack_from("<I", r_wm, 8)[0] == STATUS_SUCCESS
                    fid_wm = r_wm[64 + 64 : 64 + 80]
                    info_wm = hm.get(fid_wm)
                    assert info_wm is not None and info_wm.can_read is False
                    assert _read(fid_wm) == STATUS_ACCESS_DENIED

                    r_ov = _create("writeonly.txt", MAXIMUM_ALLOWED, FILE_OVERWRITE)
                    assert struct.unpack_from("<I", r_ov, 8)[0] == STATUS_SUCCESS
                    fid_ov = r_ov[64 + 64 : 64 + 80]
                    assert _write(fid_ov, b"NEW") == STATUS_SUCCESS
                    assert _read(fid_ov) == STATUS_ACCESS_DENIED
                hm.close_all()
                target.chmod(0o600)
                assert target.read_bytes() == b"NEW"
        finally:
            hm.close_all()
            if target.exists():
                target.chmod(0o600)
        assert hm.fd_budget.in_use == 0

    def test_tcp_server_recovers_when_worker_thread_start_fails(self, tmp_path):
        """Thread.start() RuntimeError cleans up, keeps accepting, and stops cleanly."""
        import threading

        srv = QuicksandSMBTCPServer()
        srv.start()
        try:
            srv.add_share(tmp_path, readonly=True)
            assert srv.port is not None

            real_start = threading.Thread.start
            failed_once = threading.Event()
            served_second = threading.Event()

            def _flaky_start(self_thread: threading.Thread) -> None:
                if self_thread.name == "quicksand-smb-conn" and not failed_once.is_set():
                    failed_once.set()
                    raise RuntimeError("can't start new thread")
                if self_thread.name == "quicksand-smb-conn":
                    served_second.set()
                real_start(self_thread)

            with patch.object(threading.Thread, "start", _flaky_start):
                # First connection triggers Thread.start() RuntimeError and must be closed cleanly.
                with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as s1:
                    s1.settimeout(2.0)
                    assert failed_once.wait(timeout=2.0)
                    assert s1.recv(16) == b""

                # Second connection after transient exhaustion must still be accepted & served.
                with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as s2:
                    assert served_second.wait(timeout=2.0)
                    s2.close()
        finally:
            # Must not raise RuntimeError("cannot join thread before it is started").
            srv.stop()
        assert len(srv._conn_threads) == 0
        assert len(srv._active_conns) == 0

    @pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX test")
    def test_serve_unix_socket_bind_failure_preserves_existing_path_and_identity(self):
        """serve_unix_socket keeps existing files/sockets on bind error and checks inode."""
        import tempfile
        from pathlib import Path

        from quicksand_smb import _unlink_if_same_socket, serve_unix_socket
        from quicksand_smb._config import SMBConfig

        # Use a short /tmp dir to stay well under macOS's 104-byte AF_UNIX path limit.
        with tempfile.TemporaryDirectory(prefix="qs-u-") as short_dir:
            base = Path(short_dir)

            # (a) Existing regular file at socket_path must survive bind() failure.
            regular_file = base / "keep.txt"
            regular_file.write_bytes(b"precious-data")
            with pytest.raises(OSError):
                serve_unix_socket(regular_file, SMBConfig(shares={}))
            assert regular_file.exists()
            assert regular_file.read_bytes() == b"precious-data"

            # (b) Existing live Unix socket at socket_path must survive bind() failure.
            live_path = base / "live.sock"
            existing_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                existing_sock.bind(str(live_path))
                existing_sock.listen(1)
                orig_stat = os.lstat(live_path)
                with pytest.raises(OSError):
                    serve_unix_socket(live_path, SMBConfig(shares={}))
                assert live_path.exists()
                after_stat = os.lstat(live_path)
                assert (after_stat.st_dev, after_stat.st_ino) == (
                    orig_stat.st_dev,
                    orig_stat.st_ino,
                )

                # (c) _unlink_if_same_socket skips changed inodes and removes exact matches only.
                _unlink_if_same_socket(live_path, (orig_stat.st_dev, orig_stat.st_ino + 999999))
                assert live_path.exists()
                _unlink_if_same_socket(live_path, (orig_stat.st_dev, orig_stat.st_ino))
                assert not live_path.exists()
            finally:
                existing_sock.close()
                live_path.unlink(missing_ok=True)

    @pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX subprocess test")
    def test_unix_server_ignores_untrusted_cwd_and_relative_pythonpath(self, tmp_path, monkeypatch):
        """QuicksandSMBUnixServer uses -P, private cwd, and sanitized env against shadowing."""
        hostile_dir = tmp_path / "untrusted_cwd"
        hostile_dir.mkdir()
        (hostile_dir / "quicksand_smb.py").write_text(
            'raise RuntimeError("untrusted cwd shadowed quicksand_smb")\n',
            encoding="utf-8",
        )
        (hostile_dir / "logging.py").write_text(
            'raise RuntimeError("untrusted cwd shadowed stdlib logging")\n',
            encoding="utf-8",
        )

        abs_entry = str(tmp_path / "abs_extra")
        monkeypatch.chdir(hostile_dir)
        monkeypatch.setenv("PYTHONPATH", os.pathsep.join(["", ".", "rel/dir", abs_entry]))
        monkeypatch.setenv("PYTHONSTARTUP", str(hostile_dir / "quicksand_smb.py"))
        monkeypatch.setenv("PYTHONINSPECT", "1")

        env = QuicksandSMBUnixServer._subprocess_env()
        assert env["PYTHONSAFEPATH"] == "1"
        assert "PYTHONSTARTUP" not in env
        assert "PYTHONINSPECT" not in env
        assert env.get("PYTHONPATH") == abs_entry

        srv = QuicksandSMBUnixServer()
        srv.start()
        try:
            assert srv.socket_path is not None and srv.socket_path.exists()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5.0)
                client.connect(str(srv.socket_path))
                neg_body = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"\x00" * 16, 0) + struct.pack(
                    "<H", 0x0300
                )
                frame = _smb_header(Command.NEGOTIATE) + neg_body
                client.sendall(struct.pack(">I", len(frame)) + frame)
                hdr4 = client.recv(4)
                assert len(hdr4) == 4
                resp_len = struct.unpack(">I", hdr4)[0]
                resp = client.recv(resp_len)
                assert resp[:4] == b"\xfeSMB"
                assert struct.unpack_from("<I", resp, 8)[0] == 0
        finally:
            srv.stop()

    @pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX selector test")
    def test_unix_server_wait_ready_handles_high_fd_via_selector(self):
        """_wait_ready uses selectors.DefaultSelector instead of select.select for FD >= 1024."""
        import subprocess
        from types import SimpleNamespace
        from typing import cast

        srv = QuicksandSMBUnixServer()
        registered_fds: list[int] = []

        class _FakeSelector:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def register(self, fileobj, events):
                registered_fds.append(fileobj)

            def select(self, timeout=None):
                return [(None, 1)]

        fake_proc = cast(
            subprocess.Popen[bytes],
            SimpleNamespace(
                stdout=SimpleNamespace(fileno=lambda: 1500),
                poll=lambda: None,
                returncode=None,
            ),
        )
        with (
            patch(
                "quicksand_core.host.smb.selectors.DefaultSelector",
                return_value=_FakeSelector(),
            ),
            patch("quicksand_core.host.smb.os.read", return_value=b"READY\n") as mock_read,
        ):
            srv._wait_ready(fake_proc, timeout=1.0)

        assert registered_fds == [1500]
        mock_read.assert_called_once_with(1500, 256)

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX Unix SMB subprocess test")
    def test_unix_server_add_share_resolves_relative_host_path(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ):
        """Relative Mount/add_share paths resolve in the caller cwd, not child socket_dir."""
        import json

        caller_dir = tmp_path / "caller-workspace"
        caller_dir.mkdir()
        (caller_dir / "sentinel.txt").write_text("from-caller")
        monkeypatch.chdir(caller_dir)

        srv = QuicksandSMBUnixServer()
        srv.start()
        try:
            dot_share = srv.add_share(".", readonly=True)
            sub_share = srv.add_share("./nested/sub", readonly=False)

            assert srv._config_path is not None
            raw_cfg = json.loads(srv._config_path.read_text(encoding="utf-8"))
            shares_cfg = raw_cfg["shares"]
            dot_resolved = str(caller_dir.resolve())
            sub_resolved = str((caller_dir / "nested" / "sub").resolve())

            assert shares_cfg[dot_share]["host_path"] == dot_resolved
            assert shares_cfg[sub_share]["host_path"] == sub_resolved
            assert srv._socket_dir is not None
            assert shares_cfg[dot_share]["host_path"] != str(srv._socket_dir.resolve())
            assert (caller_dir / "nested" / "sub").is_dir()

            shares_by_name = {s["share_name"]: s["host_path"] for s in srv.list_shares()}
            assert shares_by_name[dot_share] == dot_resolved
            assert shares_by_name[sub_share] == sub_resolved
        finally:
            srv.stop()

    def test_tcp_server_uses_exclusive_addr_use_on_windows(self):
        """Windows SMB TCP bind sets SO_EXCLUSIVEADDRUSE instead of SO_REUSEADDR."""
        real_socket = socket.socket
        recorded_opts: list[tuple[int, int, int]] = []

        class _RecordingSock:
            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def setsockopt(self, level: int, optname: int, value: int) -> None:
                recorded_opts.append((level, optname, value))
                if optname != 99999:
                    self._inner.setsockopt(level, optname, value)

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        srv_win = QuicksandSMBTCPServer()
        with (
            patch("quicksand_core.host.smb.sys.platform", "win32"),
            patch("quicksand_core.host.smb.socket.SO_EXCLUSIVEADDRUSE", 99999, create=True),
            patch(
                "quicksand_core.host.smb.socket.socket",
                side_effect=lambda *a, **kw: _RecordingSock(real_socket(*a, **kw)),
            ),
        ):
            sock = srv_win._bind_server_socket()
            sock.close()
        assert (socket.SOL_SOCKET, 99999, 1) in recorded_opts
        assert (socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) not in recorded_opts

        recorded_opts.clear()
        srv_posix = QuicksandSMBTCPServer()
        with (
            patch("quicksand_core.host.smb.sys.platform", "linux"),
            patch(
                "quicksand_core.host.smb.socket.socket",
                side_effect=lambda *a, **kw: _RecordingSock(real_socket(*a, **kw)),
            ),
        ):
            sock = srv_posix._bind_server_socket()
            sock.close()
        assert (socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) in recorded_opts

    def test_handle_delete_and_write_attributes_enforced(self, tmp_path):
        """SET_INFO rename/disposition/basic and FILE_DELETE_ON_CLOSE enforce handle rights."""
        import errno

        from quicksand_smb._files import (
            DELETE,
            FILE_DELETE_ON_CLOSE,
            FILE_OPEN,
            FILE_READ_DATA,
            FILE_WRITE_ATTRIBUTES,
            MAXIMUM_ALLOWED,
            HandleManager,
            OpenFileBudget,
            handle_close,
            handle_create,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_BASIC_INFORMATION,
            FILE_DISPOSITION_INFORMATION,
            FILE_RENAME_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_set_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "item.txt"
        target.write_bytes(b"payload")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}

        def _create(name: str, access: int, create_options: int = 0) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    FILE_OPEN,
                    create_options,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _set_info(fid: bytes, info_class: int, buf: bytes) -> int:
            hdr = _smb_header(Command.SET_INFO)
            body = (
                struct.pack(
                    "<HBBIHHII",
                    33,
                    SMB2_0_INFO_FILE,
                    info_class,
                    len(buf),
                    64 + 32,
                    0,
                    0,
                    0,
                )[:16]
                + fid
                + buf
            )
            resp = handle_set_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _close(fid: bytes) -> int:
            hdr = _smb_header(Command.CLOSE)
            body = struct.pack("<HHI16s", 24, 0, 0, fid)
            resp = handle_close(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        basic_buf = struct.pack("<QQQQI", 0, 0, 133500000000000000, 0, 0)
        disp_buf = struct.pack("<B", 1)
        new_name_b = "moved.txt".encode("utf-16-le")
        rename_buf = struct.pack("<B7xQI", 1, 0, len(new_name_b)) + new_name_b

        try:
            # 1. FILE_READ_DATA-only handle cannot set basic info, disposition,
            #    rename, or delete-on-close.
            r_doc = _create("item.txt", FILE_READ_DATA, FILE_DELETE_ON_CLOSE)
            assert struct.unpack_from("<I", r_doc, 8)[0] == STATUS_ACCESS_DENIED

            r_ro = _create("item.txt", FILE_READ_DATA)
            assert struct.unpack_from("<I", r_ro, 8)[0] == STATUS_SUCCESS
            fid_ro = r_ro[64 + 64 : 64 + 80]
            assert _set_info(fid_ro, FILE_BASIC_INFORMATION, basic_buf) == STATUS_ACCESS_DENIED
            assert _set_info(fid_ro, FILE_DISPOSITION_INFORMATION, disp_buf) == STATUS_ACCESS_DENIED
            assert _set_info(fid_ro, FILE_RENAME_INFORMATION, rename_buf) == STATUS_ACCESS_DENIED
            assert _close(fid_ro) == STATUS_SUCCESS
            assert target.exists()

            # 2. FILE_WRITE_ATTRIBUTES-only allows BASIC_INFORMATION, denies
            #    rename, disposition, and write.
            r_attr = _create("item.txt", FILE_WRITE_ATTRIBUTES)
            assert struct.unpack_from("<I", r_attr, 8)[0] == STATUS_SUCCESS
            fid_attr = r_attr[64 + 64 : 64 + 80]
            assert _set_info(fid_attr, FILE_BASIC_INFORMATION, basic_buf) == STATUS_SUCCESS
            assert (
                _set_info(fid_attr, FILE_DISPOSITION_INFORMATION, disp_buf) == STATUS_ACCESS_DENIED
            )
            assert _set_info(fid_attr, FILE_RENAME_INFORMATION, rename_buf) == STATUS_ACCESS_DENIED
            assert _write(fid_attr, b"x") == STATUS_ACCESS_DENIED
            assert _close(fid_attr) == STATUS_SUCCESS

            # 3. MAXIMUM_ALLOWED O_RDONLY fallback clears can_delete and can_write_attributes,
            #    and refuses FILE_DELETE_ON_CLOSE instead of downgrading.
            real_open = os.open

            def _deny_write_open(path: str, flags: int, mode: int = 0o777):
                if flags & (os.O_RDWR | os.O_WRONLY):
                    raise PermissionError(errno.EACCES, "Permission denied", path)
                return real_open(path, flags, mode)

            with patch("quicksand_smb._files.os.open", side_effect=_deny_write_open):
                r_max_doc = _create("item.txt", MAXIMUM_ALLOWED, FILE_DELETE_ON_CLOSE)
                assert struct.unpack_from("<I", r_max_doc, 8)[0] == STATUS_ACCESS_DENIED

                r_max_ro = _create("item.txt", MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_max_ro, 8)[0] == STATUS_SUCCESS
                fid_max_ro = r_max_ro[64 + 64 : 64 + 80]
                assert (
                    _set_info(fid_max_ro, FILE_BASIC_INFORMATION, basic_buf) == STATUS_ACCESS_DENIED
                )
                assert (
                    _set_info(fid_max_ro, FILE_DISPOSITION_INFORMATION, disp_buf)
                    == STATUS_ACCESS_DENIED
                )
                assert (
                    _set_info(fid_max_ro, FILE_RENAME_INFORMATION, rename_buf)
                    == STATUS_ACCESS_DENIED
                )
                assert _close(fid_max_ro) == STATUS_SUCCESS

            # 4. DELETE-only allows rename + disposition delete, denies BASIC_INFORMATION and WRITE.
            r_del = _create("item.txt", DELETE)
            assert struct.unpack_from("<I", r_del, 8)[0] == STATUS_SUCCESS
            fid_del = r_del[64 + 64 : 64 + 80]
            assert _set_info(fid_del, FILE_BASIC_INFORMATION, basic_buf) == STATUS_ACCESS_DENIED
            assert _write(fid_del, b"x") == STATUS_ACCESS_DENIED
            assert _set_info(fid_del, FILE_RENAME_INFORMATION, rename_buf) == STATUS_SUCCESS
            assert (tmp_path / "moved.txt").exists()
            assert _set_info(fid_del, FILE_DISPOSITION_INFORMATION, disp_buf) == STATUS_SUCCESS
            assert _close(fid_del) == STATUS_SUCCESS
            assert not (tmp_path / "moved.txt").exists()
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_maximum_allowed_preserves_explicit_rights_and_query_info_access_mask(self, tmp_path):
        """MAXIMUM_ALLOWED fallback keeps explicit rights and QUERY_INFO exposes granted mask."""
        import errno

        from quicksand_smb._files import (
            DELETE,
            FILE_APPEND_DATA,
            FILE_OPEN,
            FILE_READ_DATA,
            FILE_WRITE_ATTRIBUTES,
            FILE_WRITE_DATA,
            MAXIMUM_ALLOWED,
            HandleManager,
            OpenFileBudget,
            handle_close,
            handle_create,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_ACCESS_INFORMATION,
            FILE_ALL_INFORMATION,
            FILE_BASIC_INFORMATION,
            FILE_RENAME_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_query_info,
            handle_set_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        target = tmp_path / "doc.txt"
        target.write_bytes(b"hello")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}
        real_open = os.open

        def _deny_write_open(path: str, flags: int, mode: int = 0o777):
            if flags & (os.O_RDWR | os.O_WRONLY):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, mode)

        def _erofs_write_open(path: str, flags: int, mode: int = 0o777):
            if flags & (os.O_RDWR | os.O_WRONLY):
                raise OSError(errno.EROFS, "Read-only file system", path)
            return real_open(path, flags, mode)

        def _deny_read_open(path: str, flags: int, mode: int = 0o777):
            accmode = flags & (os.O_WRONLY | os.O_RDWR)
            if accmode in (os.O_RDWR, os.O_RDONLY):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, mode)

        def _create(name: str, access: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    FILE_OPEN,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _query_access(fid: bytes, info_class: int) -> int:
            hdr = _smb_header(Command.QUERY_INFO)
            body = struct.pack(
                "<HBBIHHIII16s",
                41,
                SMB2_0_INFO_FILE,
                info_class,
                4096,
                0,
                0,
                0,
                0,
                0,
                fid,
            )
            resp = handle_query_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
            out_off = struct.unpack_from("<H", resp, 64 + 2)[0]
            out_len = struct.unpack_from("<I", resp, 64 + 4)[0]
            buf = resp[out_off : out_off + out_len]
            if info_class == FILE_ACCESS_INFORMATION:
                return struct.unpack_from("<I", buf, 0)[0]
            # FileAllInformation: Basic(40)+Standard(24)+Internal(8)+EA(4)=76
            return struct.unpack_from("<I", buf, 76)[0]

        def _set_info(fid: bytes, info_class: int, buf: bytes) -> int:
            hdr = _smb_header(Command.SET_INFO)
            body = (
                struct.pack(
                    "<HBBIHHII",
                    33,
                    SMB2_0_INFO_FILE,
                    info_class,
                    len(buf),
                    64 + 32,
                    0,
                    0,
                    0,
                )[:16]
                + fid
                + buf
            )
            resp = handle_set_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _close(fid: bytes) -> None:
            hdr = _smb_header(Command.CLOSE)
            body = struct.pack("<HHI16s", 24, 0, 0, fid)
            handle_close(SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body), hm)

        basic_buf = struct.pack("<QQQQI", 0, 0, 133500000000000000, 0, 0)
        new_name_b = "renamed-doc.txt".encode("utf-16-le")
        rename_buf = struct.pack("<B7xQI", 1, 0, len(new_name_b)) + new_name_b

        try:
            # 1. FILE_READ_DATA-only handle reports exact granted access (no write/delete/attr).
            r_ro = _create("doc.txt", FILE_READ_DATA)
            assert struct.unpack_from("<I", r_ro, 8)[0] == STATUS_SUCCESS
            fid_ro = r_ro[64 + 64 : 64 + 80]
            assert _query_access(fid_ro, FILE_ACCESS_INFORMATION) == FILE_READ_DATA
            assert _query_access(fid_ro, FILE_ALL_INFORMATION) == FILE_READ_DATA
            _close(fid_ro)

            # 1b. Metadata-only write requests preserve their requested bit instead of 0x0,
            # while still denying data writes.
            from quicksand_smb._files import (
                FILE_DELETE_CHILD,
                FILE_WRITE_EA,
                WRITE_DAC,
                WRITE_OWNER,
            )

            for meta_bit in (FILE_WRITE_EA, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER):
                r_meta = _create("doc.txt", meta_bit)
                assert struct.unpack_from("<I", r_meta, 8)[0] == STATUS_SUCCESS
                fid_meta = r_meta[64 + 64 : 64 + 80]
                assert _query_access(fid_meta, FILE_ACCESS_INFORMATION) == meta_bit
                assert _query_access(fid_meta, FILE_ALL_INFORMATION) == meta_bit
                assert _write(fid_meta, b"x") == STATUS_ACCESS_DENIED
                _close(fid_meta)

            with patch("quicksand_smb._files.os.open", side_effect=_deny_write_open):
                # 2. Plain MAXIMUM_ALLOWED fallback drops write, metadata-write, delete, and attr.
                r_max = _create("doc.txt", MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_max, 8)[0] == STATUS_SUCCESS
                fid_max = r_max[64 + 64 : 64 + 80]
                max_mask = _query_access(fid_max, FILE_ACCESS_INFORMATION)
                assert max_mask == _query_access(fid_max, FILE_ALL_INFORMATION)
                assert max_mask & FILE_READ_DATA
                assert not (
                    max_mask
                    & (
                        FILE_WRITE_DATA
                        | FILE_APPEND_DATA
                        | FILE_WRITE_EA
                        | FILE_DELETE_CHILD
                        | WRITE_DAC
                        | WRITE_OWNER
                        | DELETE
                        | FILE_WRITE_ATTRIBUTES
                    )
                )
                _close(fid_max)

                # 2b. FILE_WRITE_EA | MAXIMUM_ALLOWED preserves only the explicit
                # metadata-write bit on EACCES (dropping unrequested aux write bits).
                r_ea = _create("doc.txt", FILE_WRITE_EA | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_ea, 8)[0] == STATUS_SUCCESS
                fid_ea = r_ea[64 + 64 : 64 + 80]
                ea_mask = _query_access(fid_ea, FILE_ACCESS_INFORMATION)
                assert ea_mask == _query_access(fid_ea, FILE_ALL_INFORMATION)
                assert ea_mask & FILE_WRITE_EA
                assert not (
                    ea_mask & (FILE_WRITE_DATA | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER)
                )
                assert _write(fid_ea, b"x") == STATUS_ACCESS_DENIED
                _close(fid_ea)

                # 3. FILE_WRITE_ATTRIBUTES | MAXIMUM_ALLOWED preserves explicit write-attributes.
                r_attr = _create("doc.txt", FILE_WRITE_ATTRIBUTES | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_attr, 8)[0] == STATUS_SUCCESS
                fid_attr = r_attr[64 + 64 : 64 + 80]
                attr_mask = _query_access(fid_attr, FILE_ACCESS_INFORMATION)
                assert attr_mask == _query_access(fid_attr, FILE_ALL_INFORMATION)
                assert attr_mask & FILE_WRITE_ATTRIBUTES
                assert not (attr_mask & (FILE_WRITE_DATA | DELETE))
                assert _set_info(fid_attr, FILE_BASIC_INFORMATION, basic_buf) == STATUS_SUCCESS
                assert _set_info(fid_attr, FILE_RENAME_INFORMATION, rename_buf) == (
                    STATUS_ACCESS_DENIED
                )
                assert _write(fid_attr, b"x") == STATUS_ACCESS_DENIED
                _close(fid_attr)

                # 4. DELETE | MAXIMUM_ALLOWED preserves explicit DELETE on EACCES fallback.
                r_del = _create("doc.txt", DELETE | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_del, 8)[0] == STATUS_SUCCESS
                fid_del = r_del[64 + 64 : 64 + 80]
                del_mask = _query_access(fid_del, FILE_ACCESS_INFORMATION)
                assert del_mask == _query_access(fid_del, FILE_ALL_INFORMATION)
                assert del_mask & DELETE
                assert not (del_mask & (FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES))
                assert _set_info(fid_del, FILE_BASIC_INFORMATION, basic_buf) == STATUS_ACCESS_DENIED
                assert _write(fid_del, b"x") == STATUS_ACCESS_DENIED
                assert _set_info(fid_del, FILE_RENAME_INFORMATION, rename_buf) == STATUS_SUCCESS
                _close(fid_del)

            # 5. On EROFS, explicit DELETE / FILE_WRITE_ATTRIBUTES / FILE_WRITE_EA + MAXIMUM_ALLOWED
            # fails closed.
            with patch("quicksand_smb._files.os.open", side_effect=_erofs_write_open):
                r_erofs_del = _create("renamed-doc.txt", DELETE | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_erofs_del, 8)[0] == STATUS_ACCESS_DENIED
                r_erofs_attr = _create("renamed-doc.txt", FILE_WRITE_ATTRIBUTES | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_erofs_attr, 8)[0] == STATUS_ACCESS_DENIED
                r_erofs_ea = _create("renamed-doc.txt", FILE_WRITE_EA | MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_erofs_ea, 8)[0] == STATUS_ACCESS_DENIED

            # 6. MAXIMUM_ALLOWED O_WRONLY fallback clears FILE_READ_DATA and FILE_EXECUTE,
            # and refuses to downgrade when FILE_EXECUTE was explicitly requested.
            from quicksand_smb._files import FILE_EXECUTE

            with patch("quicksand_smb._files.os.open", side_effect=_deny_read_open):
                r_wo = _create("renamed-doc.txt", MAXIMUM_ALLOWED)
                assert struct.unpack_from("<I", r_wo, 8)[0] == STATUS_SUCCESS
                fid_wo = r_wo[64 + 64 : 64 + 80]
                wo_mask = _query_access(fid_wo, FILE_ACCESS_INFORMATION)
                assert wo_mask == _query_access(fid_wo, FILE_ALL_INFORMATION)
                assert not (wo_mask & (FILE_READ_DATA | FILE_EXECUTE))
                assert wo_mask & FILE_WRITE_DATA
                _close(fid_wo)

                r_exec_denied = _create("renamed-doc.txt", MAXIMUM_ALLOWED | FILE_EXECUTE)
                assert struct.unpack_from("<I", r_exec_denied, 8)[0] == STATUS_ACCESS_DENIED
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_execute_only_read_and_directory_list_right_enforced(self, tmp_path):
        """MS-SMB2: READ allows FILE_EXECUTE; QUERY_DIRECTORY requires FILE_LIST_DIRECTORY."""
        import struct

        from quicksand_smb._files import (
            FILE_DIRECTORY_FILE,
            FILE_EXECUTE,
            FILE_LIST_DIRECTORY,
            FILE_OPEN,
            FILE_READ_ATTRIBUTES,
            FILE_READ_DATA,
            FILE_WRITE_DATA,
            GENERIC_EXECUTE,
            HandleManager,
            OpenFileBudget,
            handle_close,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import Command, SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_ACCESS_INFORMATION,
            FILE_ALL_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_query_directory,
            handle_query_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_SUCCESS

        share = tmp_path / "share"
        share.mkdir()
        (share / "prog.bin").write_bytes(b"ELF-payload")
        sub = share / "subdir"
        sub.mkdir()
        (sub / "child.txt").write_bytes(b"child")

        hm = HandleManager(fd_budget=OpenFileBudget(limit=16))
        shares = {"QUICKSAND0": {"host_path": str(share), "readonly": False}}
        tree_map = {1: "QUICKSAND0"}

        def _smb_header(cmd: int) -> bytes:
            return struct.pack(
                "<4sHHIHHIIQIIQ16s",
                b"\xfeSMB",
                64,
                0,
                0,
                cmd,
                0,
                0,
                0,
                1,
                0,
                1,
                1,
                b"\x00" * 16,
            )

        def _create(name: str, access: int, create_options: int = 0) -> bytes:
            name_b = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    FILE_OPEN,
                    create_options,
                    64 + 56,
                    len(name_b),
                    0,
                    0,
                )
                + name_b
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                share,
                False,
                hm,
                1,
            )

        def _read(fid: bytes, length: int = 64) -> tuple[int, bytes]:
            hdr = _smb_header(Command.READ)
            body = struct.pack("<HBBIQ16sIIIHH", 49, 0, 0, length, 0, fid, 0, 0, 0, 0, 0)
            resp = handle_read(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            status = struct.unpack_from("<I", resp, 8)[0]
            if status != STATUS_SUCCESS:
                return status, b""
            data_off = resp[64 + 2]
            data_len = struct.unpack_from("<I", resp, 64 + 4)[0]
            return status, resp[data_off : data_off + data_len]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _query_access(fid: bytes, info_class: int) -> int:
            hdr = _smb_header(Command.QUERY_INFO)
            body = struct.pack(
                "<HBBIIIHHI16s",
                41,
                SMB2_0_INFO_FILE,
                info_class,
                4096,
                0,
                0,
                0,
                0,
                0,
                fid,
            )
            resp = handle_query_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
            out_off = struct.unpack_from("<H", resp, 64 + 2)[0]
            out_len = struct.unpack_from("<I", resp, 64 + 4)[0]
            buf = resp[out_off : out_off + out_len]
            if info_class == FILE_ACCESS_INFORMATION:
                return struct.unpack_from("<I", buf, 0)[0]
            return struct.unpack_from("<I", buf, 76)[0]

        def _query_dir(fid: bytes) -> bytes:
            pattern = "*".encode("utf-16-le")
            hdr = _smb_header(Command.QUERY_DIRECTORY)
            body = struct.pack("<HBBI16sHHI", 33, 3, 0, 0, fid, 64 + 32, len(pattern), 65536)
            return handle_query_directory(
                SMBRequest(
                    header=parse_header(hdr),
                    payload=body + pattern,
                    raw=hdr + body + pattern,
                ),
                hm,
                shares,
                tree_map,
            )

        def _close(fid: bytes) -> None:
            hdr = _smb_header(Command.CLOSE)
            body = struct.pack("<HHI16s", 24, 0, 0, fid)
            handle_close(SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body), hm)

        try:
            # 1. FILE_EXECUTE and GENERIC_EXECUTE allow READ without granting FILE_READ_DATA.
            for access in (FILE_EXECUTE, GENERIC_EXECUTE):
                r_exec = _create("prog.bin", access)
                assert struct.unpack_from("<I", r_exec, 8)[0] == STATUS_SUCCESS
                fid_exec = r_exec[64 + 64 : 64 + 80]
                status, data = _read(fid_exec)
                assert status == STATUS_SUCCESS
                assert data == b"ELF-payload"
                mask = _query_access(fid_exec, FILE_ACCESS_INFORMATION)
                assert mask == _query_access(fid_exec, FILE_ALL_INFORMATION)
                assert mask & FILE_EXECUTE
                assert not (mask & FILE_READ_DATA)
                _close(fid_exec)

            # 2. FILE_EXECUTE | FILE_WRITE_DATA retains an O_RDWR fd for both READ and WRITE.
            r_exw = _create("prog.bin", FILE_EXECUTE | FILE_WRITE_DATA)
            assert struct.unpack_from("<I", r_exw, 8)[0] == STATUS_SUCCESS
            fid_exw = r_exw[64 + 64 : 64 + 80]
            assert _read(fid_exw) == (STATUS_SUCCESS, b"ELF-payload")
            assert _write(fid_exw, b"NEW") == STATUS_SUCCESS
            assert _read(fid_exw) == (STATUS_SUCCESS, b"NEW-payload")
            exw_mask = _query_access(fid_exw, FILE_ACCESS_INFORMATION)
            assert exw_mask & FILE_EXECUTE
            assert exw_mask & FILE_WRITE_DATA
            assert not (exw_mask & FILE_READ_DATA)
            _close(fid_exw)

            # 3. Write-only and metadata-only file handles still fail READ with ACCESS_DENIED.
            for denied_access in (FILE_WRITE_DATA, FILE_READ_ATTRIBUTES):
                r_no_read = _create("prog.bin", denied_access)
                assert struct.unpack_from("<I", r_no_read, 8)[0] == STATUS_SUCCESS
                fid_no_read = r_no_read[64 + 64 : 64 + 80]
                assert _read(fid_no_read) == (STATUS_ACCESS_DENIED, b"")
                _close(fid_no_read)

            # 4. QUERY_DIRECTORY denies handles lacking FILE_LIST_DIRECTORY before os.scandir.
            for denied_dir_access in (FILE_READ_ATTRIBUTES, FILE_EXECUTE):
                r_dir = _create("subdir", denied_dir_access, create_options=FILE_DIRECTORY_FILE)
                assert struct.unpack_from("<I", r_dir, 8)[0] == STATUS_SUCCESS
                fid_dir = r_dir[64 + 64 : 64 + 80]
                with patch(
                    "quicksand_smb._query.os.scandir",
                    side_effect=AssertionError("os.scandir must not run without list right"),
                ):
                    q_resp = _query_dir(fid_dir)
                assert struct.unpack_from("<I", q_resp, 8)[0] == STATUS_ACCESS_DENIED
                assert hm.fd_budget.in_use == 0
                _close(fid_dir)

            # 5. Directory handle granted FILE_LIST_DIRECTORY enumerates normally.
            r_list = _create("subdir", FILE_LIST_DIRECTORY, create_options=FILE_DIRECTORY_FILE)
            assert struct.unpack_from("<I", r_list, 8)[0] == STATUS_SUCCESS
            fid_list = r_list[64 + 64 : 64 + 80]
            q_ok = _query_dir(fid_list)
            assert struct.unpack_from("<I", q_ok, 8)[0] == STATUS_SUCCESS
            assert struct.unpack_from("<I", q_ok, 64 + 4)[0] > 0
            _close(fid_list)
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX Unix SMB subprocess test")
    def test_unix_server_stop_preserves_replaced_socket_and_nonempty_dir(self):
        """stop() only unlinks the original socket inode and removes the dir only when empty."""
        srv = QuicksandSMBUnixServer()
        srv.start()
        sock_path = srv.socket_path
        sock_dir = srv._socket_dir
        assert sock_path is not None and sock_dir is not None
        assert srv._socket_identity is not None

        marker = sock_dir / "keep-me.txt"
        marker.write_text("do-not-delete")

        replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock_path.unlink()
            replacement.bind(str(sock_path))
            replaced_st = os.lstat(sock_path)
            assert (replaced_st.st_dev, replaced_st.st_ino) != srv._socket_identity

            srv.stop()

            assert sock_dir.exists()
            assert sock_path.exists()
            after_st = os.lstat(sock_path)
            assert (after_st.st_dev, after_st.st_ino) == (replaced_st.st_dev, replaced_st.st_ino)
            assert marker.read_text() == "do-not-delete"
        finally:
            replacement.close()
            with contextlib.suppress(OSError):
                sock_path.unlink()
            with contextlib.suppress(OSError):
                marker.unlink()
            with contextlib.suppress(OSError):
                sock_dir.rmdir()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX Unix SMB subprocess test")
    def test_unix_server_start_cleans_up_when_stderr_thread_start_fails(self):
        """A failed stderr thread start preserves the original error and cleans up all resources."""
        import subprocess
        import threading
        from pathlib import Path
        from typing import Any

        srv = QuicksandSMBUnixServer()
        created_procs: list[subprocess.Popen[Any]] = []
        created_dirs: list[tuple[Path | None, Path | None]] = []
        real_popen = subprocess.Popen

        def _capture_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
            proc = real_popen(*args, **kwargs)
            created_procs.append(proc)
            created_dirs.append((srv._socket_dir, srv._temp_dir))
            return proc

        with (
            patch("quicksand_core.host.smb.subprocess.Popen", side_effect=_capture_popen),
            patch.object(
                threading.Thread,
                "start",
                side_effect=RuntimeError("can't start new thread"),
            ),
            pytest.raises(RuntimeError, match="can't start new thread"),
        ):
            srv.start()

        assert len(created_procs) == 1
        proc = created_procs[0]
        assert proc.poll() is not None
        assert proc.stderr is not None and proc.stderr.closed
        assert proc.stdout is not None and proc.stdout.closed
        sock_dir, cfg_dir = created_dirs[0]
        assert sock_dir is not None and not sock_dir.exists()
        assert cfg_dir is not None and not cfg_dir.exists()
        assert srv._stderr_thread is None
        assert srv._socket_dir is None
        assert srv._socket_path is None
        assert srv._socket_identity is None

    def test_overwrite_if_and_supersede_create_absent_file_without_overwrite_rights(self, tmp_path):
        """FILE_OVERWRITE_IF / FILE_SUPERSEDE create absent files with read-only rights safely."""
        from quicksand_smb._files import (
            FILE_APPEND_DATA,
            FILE_CREATED,
            FILE_OVERWRITE_IF,
            FILE_READ_DATA,
            FILE_SUPERSEDE,
            HandleManager,
            OpenFileBudget,
            handle_create,
            handle_read,
            handle_write,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._query import (
            FILE_END_OF_FILE_INFORMATION,
            SMB2_0_INFO_FILE,
            handle_set_info,
        )
        from quicksand_smb._status import STATUS_ACCESS_DENIED, STATUS_END_OF_FILE, STATUS_SUCCESS

        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))
        shares = {"SHARE": {"host_path": str(tmp_path), "readonly": False}}
        tree_map = {1: "SHARE"}

        def _create(name: str, access: int, disposition: int) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    access,
                    0,
                    7,
                    disposition,
                    0,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        def _read(fid: bytes) -> int:
            hdr = _smb_header(Command.READ)
            body = struct.pack("<HBBIQ16sIIIHH", 49, 0, 0, 64, 0, fid, 0, 0, 0, 0, 0)
            resp = handle_read(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _write(fid: bytes, data: bytes) -> int:
            hdr = _smb_header(Command.WRITE)
            body = (
                struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), 0, fid, 0, 0, 0, 0, 0) + data
            )
            resp = handle_write(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        def _set_eof(fid: bytes, size: int) -> int:
            buf = struct.pack("<Q", size)
            hdr = _smb_header(Command.SET_INFO)
            body = (
                struct.pack(
                    "<HBBIHHI16s",
                    33,
                    SMB2_0_INFO_FILE,
                    FILE_END_OF_FILE_INFORMATION,
                    len(buf),
                    64 + 32,
                    0,
                    0,
                    fid,
                )
                + buf
            )
            resp = handle_set_info(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                hm,
                shares,
                tree_map,
            )
            return struct.unpack_from("<I", resp, 8)[0]

        try:
            # 1. Absent file + FILE_READ_DATA succeeds with FILE_CREATED and read-only handle.
            for idx, disp in enumerate((FILE_OVERWRITE_IF, FILE_SUPERSEDE)):
                name = f"new-ro-{idx}.txt"
                resp = _create(name, FILE_READ_DATA, disp)
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_SUCCESS
                assert struct.unpack_from("<I", resp, 64 + 4)[0] == FILE_CREATED
                fid = resp[64 + 64 : 64 + 80]
                assert (tmp_path / name).read_bytes() == b""
                assert _read(fid) == STATUS_END_OF_FILE
                assert _write(fid, b"nope") == STATUS_ACCESS_DENIED
                assert _set_eof(fid, 10) == STATUS_ACCESS_DENIED
                assert (tmp_path / name).read_bytes() == b""

            # 2. Absent file + FILE_APPEND_DATA with FILE_OVERWRITE_IF creates append-only handle.
            resp_app = _create("new-app.txt", FILE_APPEND_DATA, FILE_OVERWRITE_IF)
            assert struct.unpack_from("<I", resp_app, 8)[0] == STATUS_SUCCESS
            assert struct.unpack_from("<I", resp_app, 64 + 4)[0] == FILE_CREATED
            fid_app = resp_app[64 + 64 : 64 + 80]
            assert _read(fid_app) == STATUS_ACCESS_DENIED
            assert _write(fid_app, b"log-line") == STATUS_SUCCESS
            assert _set_eof(fid_app, 0) == STATUS_ACCESS_DENIED
            assert (tmp_path / "new-app.txt").read_bytes() == b"log-line"

            # 3. Concurrent-creation race between stat() and os.open() must return
            #    STATUS_ACCESS_DENIED and never truncate the concurrently created file.
            real_open = os.open
            for idx, disp in enumerate((FILE_OVERWRITE_IF, FILE_SUPERSEDE)):
                race_target = tmp_path / f"race-{idx}.txt"

                def _create_before_open(
                    path: str, flags: int, mode: int = 0o777, target_file=race_target
                ):
                    target_file.write_bytes(b"concurrent-data")
                    return real_open(path, flags, mode)

                with patch("quicksand_smb._files.os.open", side_effect=_create_before_open):
                    resp_race = _create(race_target.name, FILE_READ_DATA, disp)
                assert struct.unpack_from("<I", resp_race, 8)[0] == STATUS_ACCESS_DENIED
                assert race_target.read_bytes() == b"concurrent-data"
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0

    def test_directory_overwrite_supersede_and_conflicting_options_rejected(self, tmp_path):
        """Directory overwrite/supersede and conflicting dir flags return INVALID_PARAMETER."""
        from quicksand_smb._files import (
            DELETE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
            FILE_NON_DIRECTORY_FILE,
            FILE_OPEN,
            FILE_OPEN_IF,
            FILE_OVERWRITE,
            FILE_OVERWRITE_IF,
            FILE_READ_DATA,
            FILE_SUPERSEDE,
            FILE_WRITE_DATA,
            HandleManager,
            OpenFileBudget,
            handle_create,
        )
        from quicksand_smb._protocol import SMBRequest, parse_header
        from quicksand_smb._status import STATUS_INVALID_PARAMETER, STATUS_SUCCESS

        existing_dir = tmp_path / "existing-dir"
        existing_dir.mkdir()
        (existing_dir / "keep.txt").write_text("intact")
        hm = HandleManager(fd_budget=OpenFileBudget(limit=8))

        def _create(name: str, disp: int, create_options: int = 0) -> bytes:
            nb = name.encode("utf-16-le")
            hdr = _smb_header(Command.CREATE)
            body = (
                struct.pack(
                    "<HBBIqQIIIIIHHII",
                    57,
                    0,
                    0,
                    0,
                    0,
                    0,
                    FILE_READ_DATA | FILE_WRITE_DATA | DELETE,
                    0,
                    7,
                    disp,
                    create_options,
                    64 + 56,
                    len(nb),
                    0,
                    0,
                )
                + nb
            )
            return handle_create(
                SMBRequest(header=parse_header(hdr), payload=body, raw=hdr + body),
                tmp_path,
                False,
                hm,
                1,
            )

        try:
            # 1. FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE is always invalid.
            for disp in (FILE_OPEN, FILE_CREATE, FILE_OPEN_IF):
                resp = _create("conflict", disp, FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE)
                assert struct.unpack_from("<I", resp, 8)[0] == STATUS_INVALID_PARAMETER
            assert not (tmp_path / "conflict").exists()

            # 2. FILE_DIRECTORY_FILE with SUPERSEDE / OVERWRITE / OVERWRITE_IF is invalid
            #    for both absent and existing paths, and must never create a regular file.
            for disp in (FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF):
                resp_absent = _create(f"absent-dir-{disp}", disp, FILE_DIRECTORY_FILE)
                assert struct.unpack_from("<I", resp_absent, 8)[0] == STATUS_INVALID_PARAMETER
                assert not (tmp_path / f"absent-dir-{disp}").exists()

                resp_existing = _create("existing-dir", disp, FILE_DIRECTORY_FILE)
                assert struct.unpack_from("<I", resp_existing, 8)[0] == STATUS_INVALID_PARAMETER

            # 3. Opening an existing directory with create_options=0 and
            #    SUPERSEDE / OVERWRITE / OVERWRITE_IF must also fail with INVALID_PARAMETER.
            for disp in (FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF):
                resp_dir = _create("existing-dir", disp, 0)
                assert struct.unpack_from("<I", resp_dir, 8)[0] == STATUS_INVALID_PARAMETER

            # Existing directory and its contents remain intact, and valid dir open still works.
            assert (existing_dir / "keep.txt").read_text() == "intact"
            ok_dir = _create("existing-dir", FILE_OPEN, FILE_DIRECTORY_FILE)
            assert struct.unpack_from("<I", ok_dir, 8)[0] == STATUS_SUCCESS
        finally:
            hm.close_all()
        assert hm.fd_budget.in_use == 0
