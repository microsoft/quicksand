"""Share revocation through the dispatcher and both real SMB transports."""

from __future__ import annotations

import contextlib
import json
import multiprocessing
import os
import socket
import struct
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from multiprocessing.process import BaseProcess
from pathlib import Path
from unittest.mock import patch

import pytest
from quicksand_core.host.smb import QuicksandSMBServer, QuicksandSMBTCPServer
from quicksand_core.sandbox import ExecuteResult
from quicksand_smb import SMBConfig, SMBSession, _dispatch, _serve_loop
from quicksand_smb._files import _filetime, _pwrite
from quicksand_smb._protocol import (
    Command,
    parse_request,
    read_frame_from_sock,
    split_compound,
    write_frame_to_sock,
)
from quicksand_smb._status import (
    STATUS_ACCESS_DENIED,
    STATUS_BAD_NETWORK_NAME,
    STATUS_INVALID_HANDLE,
    STATUS_NETWORK_NAME_DELETED,
    STATUS_SUCCESS,
)

from tests.unit.smb.test_smb_server import _frame, _get_status, _smb_header
from tests.unit.test_mounts import _MockSandbox

Client = Callable[[bytes], bytes]


def _dispatch_client(session: SMBSession) -> Client:
    return lambda packet: _dispatch(session, parse_request(packet))


def _tree_request(name: str) -> bytes:
    path = f"\\\\server\\{name}".encode("utf-16-le")
    return (
        _smb_header(Command.TREE_CONNECT, session_id=1)
        + struct.pack("<HHHH", 9, 0, 72, len(path))
        + path
    )


def _connect(send: Client, name: str) -> int:
    response = send(_tree_request(name))
    assert _get_status(response) == STATUS_SUCCESS
    return struct.unpack_from("<I", response, 36)[0]


def _create_request(
    tree: int,
    name: str,
    *,
    options: int = 0,
    disposition: int = 1,
    access: int = 0x12019F,
) -> bytes:
    filename = name.encode("utf-16-le")
    return (
        _smb_header(Command.CREATE, tree_id=tree, session_id=1)
        + struct.pack(
            "<HBBIqQIIIIIHHII",
            57,
            0,
            0,
            0,
            0,
            0,
            access,
            0x80,
            7,
            disposition,
            options,
            120,
            len(filename),
            0,
            0,
        )
        + filename
    )


def _open(send: Client, tree: int, name: str, *, options: int = 0, access: int = 0x12019F) -> bytes:
    response = send(_create_request(tree, name, options=options, access=access))
    assert _get_status(response) == STATUS_SUCCESS
    return response[128:144]


def _file_request(operation: str, tree: int, file_id: bytes) -> bytes:
    if operation == "read":
        command = Command.READ
        body = struct.pack("<HBBIQ16sIIIHH", 49, 0, 0, 4096, 0, file_id, 0, 0, 0, 0, 0)
    elif operation == "write":
        command = Command.WRITE
        data = b"guest-write"
        body = struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, file_id, 0, 0, 0, 0, 0) + data
    elif operation in ("close", "flush"):
        command = Command.CLOSE if operation == "close" else Command.FLUSH
        body = struct.pack("<HH4x16s", 24, 1 if operation == "close" else 0, file_id)
    elif operation == "query-info":
        command = Command.QUERY_INFO
        body = struct.pack("<HBBIHHIII16s", 41, 1, 4, 4096, 0, 0, 0, 0, 0, file_id)
    elif operation == "query-directory":
        command = Command.QUERY_DIRECTORY
        body = struct.pack("<HBBI16sHHI", 33, 3, 0, 0, file_id, 96, 2, 4096) + b"*\x00"
    else:
        command = Command.SET_INFO
        if operation == "set-basic":
            info_class, data = 4, struct.pack("<QQQQI", 0, _filetime(1), _filetime(1), 0, 0)
        elif operation == "set-size":
            info_class, data = 20, struct.pack("<Q", 1)
        elif operation == "set-delete":
            info_class, data = 13, b"\x01"
        elif operation == "set-allocation":
            info_class, data = 19, struct.pack("<Q", 1)
        elif operation == "set-rename":
            name = "renamed.txt".encode("utf-16-le")
            info_class, data = 10, struct.pack("<B7xQI", 0, 0, len(name)) + name
        else:
            raise ValueError(operation)
        body = struct.pack("<HBBIHHI16s", 33, 1, info_class, len(data), 96, 0, 0, file_id) + data
    return _smb_header(command, tree_id=tree, session_id=1) + body


@pytest.fixture
def smb_server(request):
    server = getattr(request, "param", QuicksandSMBServer)()
    server.start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def smb_session(smb_server):
    path = str(smb_server._config_path)
    session = SMBSession(SMBConfig.from_json_file(path), config_path=path)
    try:
        yield session
    finally:
        session.close()


@contextmanager
def _wire_client(server) -> Iterator[Client]:
    with contextlib.ExitStack() as stack:
        if isinstance(server, QuicksandSMBTCPServer):
            sock = stack.enter_context(socket.create_connection(("127.0.0.1", server.port), 5))

            def send(packet: bytes) -> bytes:
                write_frame_to_sock(sock, packet)
                return read_frame_from_sock(sock)
        else:
            proc = subprocess.Popen(
                [sys.executable, "-m", "quicksand_smb", "--config", str(server._config_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            stdin, stdout = proc.stdin, proc.stdout

            def cleanup() -> None:
                stdin.close()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise
                finally:
                    stdout.close()
                    assert proc.stderr is not None
                    proc.stderr.close()
                assert proc.returncode == 0

            stack.callback(cleanup)

            def send(packet: bytes) -> bytes:
                stdin.write(_frame(packet))
                stdin.flush()
                header = stdout.read(4)
                assert len(header) == 4
                length = struct.unpack(">I", header)[0]
                response = stdout.read(length)
                assert len(response) == length
                return response

        negotiate = struct.pack("<HHHHI16sIHH", 36, 1, 0, 0, 0, os.urandom(16), 0, 0, 0)
        assert (
            _get_status(
                send(_smb_header(Command.NEGOTIATE) + negotiate[:36] + struct.pack("<H", 0x0300))
            )
            == STATUS_SUCCESS
        )
        setup = struct.pack("<HBBIIHH", 25, 0, 0, 0, 0, 88, 0).ljust(24, b"\x00")
        assert _get_status(send(_smb_header(Command.SESSION_SETUP) + setup)) == STATUS_SUCCESS
        yield send


@pytest.mark.parametrize(
    "operation",
    [
        "create",
        "read",
        "write",
        "close",
        "flush",
        "query-info",
        "query-directory",
        "set-basic",
        "set-size",
        "set-delete",
        "set-allocation",
        "set-rename",
    ],
)
async def test_unmount_revokes_each_operation_first(smb_server, smb_session, tmp_path, operation):
    """Every operation must notice revocation without a preceding TREE_CONNECT/CREATE."""
    send = _dispatch_client(smb_session)
    sandbox = _MockSandbox(lambda *_: ExecuteResult(stdout="", stderr="", exit_code=0), [])
    sandbox._smb_server = smb_server
    revoked_dir, live_dir = tmp_path / "revoked", tmp_path / "live"
    mount = await sandbox.mount(str(revoked_dir), "/mnt/revoked")
    live_name = smb_server.add_share(str(live_dir))
    (revoked_dir / "held.txt").write_bytes(b"original")
    (live_dir / "held.txt").write_bytes(b"live")
    revoked_tree = _connect(send, mount._share_name)
    live_tree = _connect(send, live_name)
    held = _open(send, revoked_tree, "held.txt", options=0x1000)
    held_info = smb_session.handles.get(held)
    assert held_info is not None
    live = _open(send, live_tree, "held.txt")
    directory = _open(send, revoked_tree, "", options=1)
    assert _get_status(send(_file_request("query-directory", revoked_tree, directory))) == 0

    await sandbox.unmount(mount)
    assert mount not in sandbox.active_mounts
    assert [share["share_name"] for share in smb_server.list_shares()] == [live_name]
    (revoked_dir / "later.txt").write_text("created after unmount")
    before = (revoked_dir / "held.txt").stat()
    packet = (
        _create_request(revoked_tree, "later.txt")
        if operation == "create"
        else _file_request(
            operation, revoked_tree, directory if operation == "query-directory" else held
        )
    )
    assert _get_status(send(packet)) == STATUS_NETWORK_NAME_DELETED
    assert held_info.fd == -1
    assert held not in smb_session.handles.handles
    assert directory not in smb_session.handles.handles
    assert (revoked_dir / "held.txt").read_bytes() == b"original"
    assert (revoked_dir / "held.txt").stat().st_mtime_ns == before.st_mtime_ns
    assert not (revoked_dir / "renamed.txt").exists()
    assert _get_status(send(_file_request("read", live_tree, held))) == STATUS_INVALID_HANDLE
    assert _get_status(send(_file_request("write", live_tree, live))) == STATUS_SUCCESS
    assert b"guest-write" in send(_file_request("read", live_tree, live))
    assert _get_status(send(_file_request("close", live_tree, live))) == STATUS_SUCCESS
    assert _get_status(send(_tree_request(mount._share_name))) == STATUS_BAD_NETWORK_NAME


@pytest.mark.parametrize("smb_server", [QuicksandSMBServer, QuicksandSMBTCPServer], indirect=True)
@pytest.mark.parametrize("readonly", [False, True])
async def test_held_wire_sessions_after_unmount(smb_server, tmp_path, readonly):
    sandbox = _MockSandbox(lambda *_: ExecuteResult(stdout="", stderr="", exit_code=0), [])
    sandbox._smb_server = smb_server
    revoked, live = tmp_path / "revoked", tmp_path / "live"
    mount = await sandbox.mount(str(revoked), "/mnt/revoked", readonly=readonly)
    live_name = smb_server.add_share(str(live))
    (revoked / "held.txt").write_bytes(b"original")
    (live / "held.txt").write_bytes(b"live")

    with contextlib.ExitStack() as stack:
        held_clients = []
        access = 0x120089 if readonly else 0x12019F
        for operation in ("create", "read", "write", "close"):
            send = stack.enter_context(_wire_client(smb_server))
            tree = _connect(send, mount._share_name)
            other_tree = _connect(send, live_name)
            held = _open(send, tree, "held.txt", access=access)
            other = _open(send, other_tree, "held.txt")
            held_clients.append((send, operation, tree, held, other_tree, other))

        await sandbox.unmount(mount)
        (revoked / "later.txt").write_text("post-unmount canary")
        for send, operation, tree, held, other_tree, other in held_clients:
            packet = (
                _create_request(tree, "later.txt")
                if operation == "create"
                else _file_request(operation, tree, held)
            )
            assert _get_status(send(packet)) == STATUS_NETWORK_NAME_DELETED
            assert (
                _get_status(send(_create_request(tree, "new.txt", disposition=2)))
                == STATUS_NETWORK_NAME_DELETED
            )
            assert _get_status(send(_file_request("write", other_tree, other))) == 0
            assert b"guest-write" in send(_file_request("read", other_tree, other))
            assert _get_status(send(_file_request("close", other_tree, other))) == 0

        with _wire_client(smb_server) as fresh:
            assert _get_status(fresh(_tree_request(mount._share_name))) == STATUS_BAD_NETWORK_NAME
            _connect(fresh, live_name)
    assert (revoked / "held.txt").read_bytes() == b"original"
    assert (revoked / "later.txt").read_text() == "post-unmount canary"
    assert not (revoked / "new.txt").exists()


@pytest.mark.parametrize("change", ["readd", "new-root", "readonly", "change-and-revert"])
def test_replaced_grant_never_reauthorizes_old_tree(smb_server, smb_session, tmp_path, change):
    send = _dispatch_client(smb_session)
    (tmp_path / "held.txt").write_bytes(b"original")
    with patch("quicksand_core.host.smb.secrets.token_hex", return_value="fixed"):
        name = smb_server.add_share(str(tmp_path))
        tree = _connect(send, name)
        held = _open(send, tree, "held.txt")
        smb_server.remove_share(name)
        replacement = tmp_path / "other" if change == "new-root" else tmp_path
        readonly = change in ("readonly", "change-and-revert")
        assert smb_server.add_share(str(replacement), readonly=readonly) == name
        if change == "change-and-revert":
            smb_server.remove_share(name)
            smb_server.add_share(str(tmp_path))
    assert _get_status(send(_file_request("read", tree, held))) == STATUS_NETWORK_NAME_DELETED
    assert _get_status(send(_create_request(tree, "held.txt"))) == STATUS_NETWORK_NAME_DELETED
    new_tree = _connect(send, name)
    (replacement / "held.txt").write_bytes(b"replacement")
    new_access = 0x120089 if change == "readonly" else 0x12019F
    new_handle = _open(send, new_tree, "held.txt", access=new_access)
    assert b"replacement" in send(_file_request("read", new_tree, new_handle))
    status = _get_status(send(_file_request("write", new_tree, new_handle)))
    assert status == (STATUS_ACCESS_DENIED if change == "readonly" else STATUS_SUCCESS)


@pytest.mark.parametrize("end", ["tree-disconnect", "logoff", "close"])
def test_revocation_discards_pending_deletions(smb_server, smb_session, tmp_path, end):
    send = _dispatch_client(smb_session)
    name = smb_server.add_share(str(tmp_path))
    tree = _connect(send, name)
    (tmp_path / "create.txt").write_bytes(b"keep")
    (tmp_path / "set-info.txt").write_bytes(b"keep")
    create_handle = _open(send, tree, "create.txt", options=0x1000)
    set_handle = _open(send, tree, "set-info.txt")
    assert _get_status(send(_file_request("set-delete", tree, set_handle))) == STATUS_SUCCESS
    smb_server.remove_share(name)
    if end == "close":
        assert (
            _get_status(send(_file_request("close", tree, create_handle)))
            == STATUS_NETWORK_NAME_DELETED
        )
    else:
        command = Command.TREE_DISCONNECT if end == "tree-disconnect" else Command.LOGOFF
        assert _get_status(send(_smb_header(command, tree_id=tree) + b"\x04\x00\x00\x00")) == 0
    assert not smb_session.handles.handles
    assert (tmp_path / "create.txt").read_bytes() == b"keep"
    assert (tmp_path / "set-info.txt").read_bytes() == b"keep"


@pytest.mark.parametrize("operation", ["read", "write", "close", "set-delete", "query-info"])
def test_file_id_requires_its_own_tree(smb_server, smb_session, tmp_path, operation):
    send = _dispatch_client(smb_session)
    name = smb_server.add_share(str(tmp_path))
    tree, other_tree = _connect(send, name), _connect(send, name)
    (tmp_path / "held.txt").write_bytes(b"original")
    held = _open(send, tree, "held.txt")
    assert _get_status(send(_file_request(operation, other_tree, held))) == STATUS_INVALID_HANDLE
    assert b"original" in send(_file_request("read", tree, held))
    assert (
        _get_status(send(_smb_header(Command.TREE_DISCONNECT, tree_id=tree) + b"\x04\x00\x00\x00"))
        == 0
    )
    assert _get_status(send(_file_request("read", other_tree, held))) == STATUS_INVALID_HANDLE
    assert _get_status(send(_create_request(tree, "held.txt"))) == STATUS_NETWORK_NAME_DELETED
    assert (tmp_path / "held.txt").read_bytes() == b"original"


@pytest.mark.parametrize("invalid", ["missing", "malformed", "bad-schema", "unreadable", "lock"])
def test_config_errors_fail_closed(smb_server, smb_session, tmp_path, invalid, caplog):
    send = _dispatch_client(smb_session)
    name = smb_server.add_share(str(tmp_path))
    tree = _connect(send, name)
    target = tmp_path / "held.txt"
    target.write_bytes(b"keep")
    held = _open(send, tree, target.name, options=0x1000)
    path = Path(smb_session.config_path)
    original = path.read_bytes()
    with contextlib.ExitStack() as stack:
        if invalid == "missing":
            path.unlink()
        elif invalid in ("malformed", "bad-schema"):
            path.write_text("{" if invalid == "malformed" else '{"shares": {"bad": {}}}')
        elif invalid == "unreadable":
            stack.enter_context(
                patch.object(SMBConfig, "from_json_file", side_effect=PermissionError("config"))
            )
        else:
            stack.enter_context(
                patch("quicksand_smb.config_lock", side_effect=PermissionError("lock"))
            )
        assert _get_status(send(_file_request("close", tree, held))) == STATUS_ACCESS_DENIED
    assert "Cannot refresh SMB share authorization" in caplog.text
    assert not smb_session.handles.handles
    assert target.read_bytes() == b"keep"
    path.write_bytes(original)
    assert _get_status(send(_file_request("read", tree, held))) == STATUS_NETWORK_NAME_DELETED


def test_legacy_config_replacement_revokes_identical_share(smb_server, smb_session, tmp_path):
    send = _dispatch_client(smb_session)
    path = Path(smb_session.config_path)
    config = json.dumps({"shares": {"legacy": {"host_path": str(tmp_path)}}})
    path.write_text(config)
    (tmp_path / "held.txt").write_bytes(b"original")
    tree = _connect(send, "legacy")
    held = _open(send, tree, "held.txt")
    assert b"original" in send(_file_request("read", tree, held))
    replacement = path.with_suffix(".tmp")
    replacement.write_text(config)
    replacement.replace(path)
    assert _get_status(send(_file_request("read", tree, held))) == STATUS_NETWORK_NAME_DELETED
    _connect(send, "legacy")


@pytest.mark.parametrize("tree_sentinel", [0, 0xFFFFFFFF])
@pytest.mark.parametrize("revoke", [False, True])
def test_related_compound_rechecks_revocation(
    smb_server, tmp_path, monkeypatch, tree_sentinel, revoke
):
    name = smb_server.add_share(str(tmp_path))
    (tmp_path / "held.txt").write_bytes(b"original")
    create = bytearray(_create_request(1, "held.txt", options=0x1000))
    next_command = (len(create) + 7) & ~7
    struct.pack_into("<I", create, 20, next_command)
    close = bytearray(_file_request("close", tree_sentinel, b"\xff" * 16))
    struct.pack_into("<I", close, 16, 0x04)
    frames = iter([_tree_request(name), bytes(create).ljust(next_command, b"\x00") + close])
    responses = []

    def dispatch(session, request):
        response = _dispatch(session, request)
        if revoke and request.header.command == Command.CREATE:
            smb_server.remove_share(name)
        return response

    def read_frame():
        try:
            return next(frames)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr("quicksand_smb._dispatch", dispatch)
    path = str(smb_server._config_path)
    _serve_loop(read_frame, responses.append, SMBConfig.from_json_file(path), path)
    compound = split_compound(responses[-1])
    assert _get_status(compound[0]) == STATUS_SUCCESS
    assert _get_status(compound[1]) == (STATUS_NETWORK_NAME_DELETED if revoke else STATUS_SUCCESS)
    if revoke:
        assert (tmp_path / "held.txt").read_bytes() == b"original"
    else:
        assert not (tmp_path / "held.txt").exists()


def _paused_write(config_path, share_name, connection):
    session = SMBSession(SMBConfig.from_json_file(config_path), config_path=config_path)
    send = _dispatch_client(session)

    def write(fd, data, offset):
        connection.send("authorized")
        assert connection.recv() == "resume"
        return _pwrite(fd, data, offset)

    try:
        tree = _connect(send, share_name)
        held = _open(send, tree, "held.txt")
        with patch("quicksand_smb._files._pwrite", write):
            response = send(_file_request("write", tree, held))
        connection.send(_get_status(response))
    finally:
        session.close()
        connection.close()


@pytest.mark.parametrize("worker_kind", ["thread", "process"])
def test_remove_share_waits_for_authorized_io(smb_server, tmp_path, worker_kind):
    name = smb_server.add_share(str(tmp_path))
    (tmp_path / "held.txt").write_bytes(b"original")
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    args = (str(smb_server._config_path), name, child)
    worker = (
        context.Process(target=_paused_write, args=args)
        if worker_kind == "process"
        else threading.Thread(target=_paused_write, args=args)
    )
    started, removed = threading.Event(), threading.Event()

    def remove():
        started.set()
        smb_server.remove_share(name)
        removed.set()

    executor = ThreadPoolExecutor(max_workers=1)
    worker.start()
    try:
        assert parent.poll(5)
        assert parent.recv() == "authorized"
        removal = executor.submit(remove)
        assert started.wait(5)
        assert not removed.wait(0.1), "revocation returned before authorized I/O completed"
        assert (tmp_path / "held.txt").read_bytes() == b"original"
        parent.send("resume")
        assert parent.poll(5)
        assert parent.recv() == STATUS_SUCCESS
        removal.result(timeout=5)
        assert smb_server.list_shares() == []
        assert (tmp_path / "held.txt").read_bytes() == b"guest-write"
    finally:
        if worker.is_alive():
            with contextlib.suppress(OSError):
                parent.send("resume")
        worker.join(timeout=5)
        if isinstance(worker, BaseProcess) and worker.is_alive():
            worker.kill()
            worker.join(timeout=5)
        executor.shutdown()
        parent.close()
        child.close()
    assert not worker.is_alive()


def test_concurrent_updates_cannot_restore_revoked_share(
    smb_server, smb_session, tmp_path, monkeypatch
):
    name = smb_server.add_share(str(tmp_path))
    send = _dispatch_client(smb_session)
    tree = _connect(send, name)
    (tmp_path / "held.txt").write_bytes(b"original")
    held = _open(send, tree, "held.txt")
    publishing, resume, removing = threading.Event(), threading.Event(), threading.Event()
    write_config = smb_server._write_config

    def paused_publish(shares):
        if len(shares) == 2:
            publishing.set()
            assert resume.wait(5)
        write_config(shares)

    def remove():
        removing.set()
        smb_server.remove_share(name)

    monkeypatch.setattr(smb_server, "_write_config", paused_publish)
    with ThreadPoolExecutor(max_workers=2) as executor:
        added = executor.submit(smb_server.add_share, str(tmp_path / "other"))
        try:
            assert publishing.wait(5)
            removed = executor.submit(remove)
            assert removing.wait(5)
        finally:
            resume.set()
        new_name = added.result(timeout=5)
        removed.result(timeout=5)
    assert [share["share_name"] for share in smb_server.list_shares()] == [new_name]
    assert _get_status(send(_file_request("read", tree, held))) == STATUS_NETWORK_NAME_DELETED
    assert _get_status(send(_tree_request(name))) == STATUS_BAD_NETWORK_NAME
    _connect(send, new_name)
