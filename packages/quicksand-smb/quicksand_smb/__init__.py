"""quicksand-smb: Pure-Python SMB3 server for host-guest directory mounts.

The dispatch loop serves connections over three transports:

- stdin/stdout (inetd-style), spawned per-connection by QEMU's guestfwd
  mechanism (legacy SLIRP), via :func:`serve_stdio`;
- a dedicated per-sandbox Unix domain socket process (macOS/Linux with
  ``quicksand-net``), via :func:`serve_unix_socket`; or
- a connected socket, used by a persistent loopback TCP listener (Windows),
  via :func:`serve_socket`.

No auth, no external deps.

Usage:
    python -m quicksand_smb --config /path/to/config.json
    python -m quicksand_smb --config /path/to/config.json --unix-socket /tmp/smb.sock

Public API:
    ShareConfig       — per-share grant configuration
    SMBConfig         — share configuration
    config_lock       — shared lock for config updates and SMB operations
    serve_stdio       — serve one connection over stdin/stdout
    serve_socket      — serve one connection over a connected socket
    serve_unix_socket — serve concurrent connections over a mode-0600 AF_UNIX socket
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import signal
import socket
import stat
import struct
import sys
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TextIO

from ._config import ShareConfig, SMBConfig, config_lock
from ._files import (
    HandleManager,
    handle_close,
    handle_create,
    handle_flush,
    handle_read,
    handle_write,
)
from ._files import (
    OpenFileBudget as OpenFileBudget,
)
from ._files import (
    create_server_fd_budget as create_server_fd_budget,
)
from ._ioctl import handle_ioctl
from ._negotiate import (
    MAX_READ_SIZE,
    MAX_TRANSACT_SIZE,
    NegotiateState,
    handle_negotiate,
    handle_session_setup,
)
from ._protocol import (
    ERROR_RESPONSE_SIZE,
    MAX_FRAME_SIZE,
    MAX_RESPONSE_FRAME_SIZE,
    SMB2_HEADER_SIZE,
    Command,
    SMBRequest,
    _init_io,
    build_error_response,
    parse_request,
    read_frame,
    read_frame_from_sock,
    split_compound,
    write_frame,
    write_frame_to_sock,
)
from ._query import handle_query_directory, handle_query_info, handle_set_info
from ._status import (
    STATUS_ACCESS_DENIED,
    STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
    STATUS_NETWORK_NAME_DELETED,
    STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS,
)
from ._tree import handle_tree_connect, handle_tree_disconnect

DEFAULT_MAX_TREES_PER_SESSION = 256

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-smb")
except Exception:
    __version__ = "0.0.0"

logger = logging.getLogger("quicksand.smb")


_FILE_ID_OFFSETS: dict[int, int] = {
    Command.CLOSE: 8,
    Command.READ: 16,
    Command.WRITE: 16,
    Command.FLUSH: 8,
    Command.QUERY_INFO: 24,
    Command.SET_INFO: 16,
    Command.QUERY_DIRECTORY: 8,
}


@dataclass
class SMBSession:
    """Per-connection server state."""

    config: SMBConfig
    config_path: str | None = None  # path to reload config from for dynamic mounts
    negotiate_state: NegotiateState | None = None
    session_id: int = 0
    next_tree_id: int = 1
    tree_map: dict[int, str] = field(default_factory=dict)  # tree_id → share_name
    tree_grants: dict[int, ShareConfig] = field(default_factory=dict)
    max_trees: int = DEFAULT_MAX_TREES_PER_SESSION
    handles: HandleManager = field(default_factory=HandleManager)

    def reload_config(self) -> None:
        """Refresh authority and discard trees and handles whose grants changed."""
        if self.config_path:
            self.config = SMBConfig.from_json_file(self.config_path)
        for tree_id, name in list(self.tree_map.items()):
            if name == "IPC$":
                continue
            share = self.config.shares.get(name)
            if share is None or self.tree_grants.get(tree_id) != share:
                self.close_tree(tree_id)

    def close_tree(self, tree_id: int) -> None:
        """Discard a tree without executing pending file deletions."""
        self.handles.close_all(tree_id)
        self.tree_map.pop(tree_id, None)
        self.tree_grants.pop(tree_id, None)

    def close(self) -> None:
        self.handles.close_all()
        self.tree_map.clear()
        self.tree_grants.clear()

    @property
    def shares_dict(self) -> dict[str, dict]:
        """Return shares as plain dicts for internal use."""
        return self.config.to_dict()["shares"]


def _dispatch(session: SMBSession, req: SMBRequest) -> bytes:
    """Authorize and execute one operation atomically with respect to revocation."""
    with ExitStack() as stack:
        try:
            stack.enter_context(config_lock(session.config_path))
            session.reload_config()
        except (OSError, ValueError, KeyError) as exc:
            logger.error("Cannot refresh SMB share authorization: %s", exc)
            session.close()
            return build_error_response(req.header, STATUS_ACCESS_DENIED)

        cmd = req.header.command
        if cmd == Command.CREATE or cmd in _FILE_ID_OFFSETS:
            if req.header.tree_id not in session.tree_grants:
                return build_error_response(req.header, STATUS_NETWORK_NAME_DELETED)
            if cmd in _FILE_ID_OFFSETS:
                offset = _FILE_ID_OFFSETS[cmd]
                if len(req.payload) < offset + 16:
                    return build_error_response(req.header, STATUS_INVALID_PARAMETER)
                info = session.handles.get(req.payload[offset : offset + 16])
                if info is None or info.tree_id != req.header.tree_id:
                    return build_error_response(req.header, STATUS_INVALID_HANDLE)

        return _dispatch_authorized(session, req)


def _dispatch_authorized(session: SMBSession, req: SMBRequest) -> bytes:
    """Dispatch a single SMB request to the appropriate handler."""
    cmd = req.header.command
    try:
        cmd_name = Command(cmd).name
    except ValueError:
        cmd_name = f"0x{cmd:04X}"
    logger.debug(
        "CMD=%s mid=%d tid=%d sid=%d payload=%d bytes",
        cmd_name,
        req.header.message_id,
        req.header.tree_id,
        req.header.session_id,
        len(req.payload),
    )

    if cmd == Command.NEGOTIATE:
        session.close()
        response, state = handle_negotiate(req)
        session.negotiate_state = state
        return response

    elif cmd == Command.SESSION_SETUP:
        session.session_id = 1
        return handle_session_setup(req, session.session_id)

    elif cmd == Command.LOGOFF:
        session.close()
        body = struct.pack("<HH", 4, 0)
        from ._protocol import build_response_header

        return build_response_header(req.header, STATUS_SUCCESS, len(body)) + body

    elif cmd == Command.TREE_CONNECT:
        if len(session.tree_map) >= session.max_trees:
            return build_error_response(req.header, STATUS_INSUFFICIENT_RESOURCES)
        response, tree_id = handle_tree_connect(
            req, session.shares_dict, session.tree_map, session.next_tree_id
        )
        if tree_id is not None:
            session.next_tree_id = tree_id + 1
            name = session.tree_map[tree_id]
            if name != "IPC$":
                session.tree_grants[tree_id] = replace(session.config.shares[name])
        return response

    elif cmd == Command.TREE_DISCONNECT:
        session.close_tree(req.header.tree_id)
        return handle_tree_disconnect(req, session.tree_map)

    elif cmd == Command.CREATE:
        share_name = session.tree_map[req.header.tree_id]
        share = session.shares_dict[share_name]
        return handle_create(
            req,
            Path(share["host_path"]),
            share["readonly"],
            session.handles,
            req.header.tree_id,
        )

    elif cmd == Command.CLOSE:
        return handle_close(req, session.handles)

    elif cmd == Command.READ:
        return handle_read(req, session.handles)

    elif cmd == Command.WRITE:
        return handle_write(req, session.handles)

    elif cmd == Command.FLUSH:
        return handle_flush(req, session.handles)

    elif cmd == Command.QUERY_INFO:
        return handle_query_info(req, session.handles, session.shares_dict, session.tree_map)

    elif cmd == Command.SET_INFO:
        return handle_set_info(req, session.handles, session.shares_dict, session.tree_map)

    elif cmd == Command.QUERY_DIRECTORY:
        return handle_query_directory(req, session.handles, session.shares_dict, session.tree_map)

    elif cmd == Command.IOCTL:
        return handle_ioctl(req, session.negotiate_state)

    elif cmd == Command.ECHO:
        body = struct.pack("<HH", 4, 0)
        from ._protocol import build_response_header

        return build_response_header(req.header, STATUS_SUCCESS, len(body)) + body

    elif cmd in (Command.LOCK, Command.CHANGE_NOTIFY, Command.CANCEL):
        return build_error_response(req.header, STATUS_NOT_IMPLEMENTED)

    else:
        return build_error_response(req.header, STATUS_NOT_IMPLEMENTED)


def _max_expected_response_size(req: SMBRequest, *, pad_to_8: bool) -> int | None:
    """Return the upper-bound wire size for SMB commands before dispatch.

    Covering every mutating and variable-length command ensures compound frames
    reject over-budget commands with STATUS_INSUFFICIENT_RESOURCES *before*
    ``_dispatch`` runs, rather than executing a side effect and then replacing
    the success response with an error.
    """
    cmd = req.header.command
    if cmd == Command.READ and len(req.payload) >= 8:
        read_len = struct.unpack_from("<I", req.payload, 4)[0]
        if read_len > MAX_READ_SIZE:
            # Let handle_read return STATUS_INVALID_PARAMETER without reading.
            return None
        size = SMB2_HEADER_SIZE + 16 + read_len
    elif cmd == Command.QUERY_DIRECTORY and len(req.payload) >= 32:
        out_len = min(struct.unpack_from("<I", req.payload, 28)[0], MAX_TRANSACT_SIZE)
        size = SMB2_HEADER_SIZE + 8 + out_len
    elif cmd == Command.QUERY_INFO and len(req.payload) >= 40:
        # QUERY_INFO layout: StructureSize(2), InfoType(1), FileInfoClass(1),
        # OutputBufferLength(4) at offset 4.
        out_len = min(struct.unpack_from("<I", req.payload, 4)[0], MAX_TRANSACT_SIZE)
        size = SMB2_HEADER_SIZE + 8 + out_len
    elif cmd == Command.CREATE:
        size = SMB2_HEADER_SIZE + 88
    elif cmd == Command.CLOSE:
        size = SMB2_HEADER_SIZE + 60
    elif cmd in (Command.WRITE, Command.TREE_CONNECT):
        size = SMB2_HEADER_SIZE + 16
    elif cmd == Command.IOCTL:
        # FSCTL_VALIDATE_NEGOTIATE_INFO returns 48-byte body + 24-byte payload.
        size = SMB2_HEADER_SIZE + 48 + 24
    elif cmd == Command.NEGOTIATE:
        # 64-byte fixed body + SPNEGO negTokenInit (~40 bytes).
        size = SMB2_HEADER_SIZE + 64 + 64
    elif cmd == Command.SESSION_SETUP:
        # 8-byte fixed body + RawNTLMSSP challenge (~92 bytes).
        size = SMB2_HEADER_SIZE + 8 + 128
    elif cmd in (Command.FLUSH, Command.TREE_DISCONNECT, Command.LOGOFF, Command.ECHO):
        size = SMB2_HEADER_SIZE + 4
    elif cmd == Command.SET_INFO:
        size = SMB2_HEADER_SIZE + 2
    else:
        return None
    return ((size + 7) & ~7) if pad_to_8 else size


def _serve_loop(
    read_frame_fn: Callable[[], bytes],
    write_frame_fn: Callable[[bytes], None],
    config: SMBConfig,
    config_path: str | None = None,
    fd_budget: OpenFileBudget | None = None,
    max_response_size: int = MAX_RESPONSE_FRAME_SIZE,
) -> None:
    """Dispatch SMB frames until the transport closes.

    Reads framed requests via ``read_frame_fn`` and writes framed responses via
    ``write_frame_fn``, so the same logic serves both the stdin/stdout (inetd)
    transport and a connected socket.
    """
    handles = HandleManager(fd_budget=fd_budget) if fd_budget is not None else HandleManager()
    session = SMBSession(config=config, config_path=config_path, handles=handles)

    try:
        while True:
            try:
                raw = read_frame_fn()
            except EOFError:
                break
            except ValueError as exc:
                logger.warning("Closing SMB connection after invalid frame: %s", exc)
                break

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug("Frame: %d bytes, hex=%s", len(raw), raw[:64].hex())

            # SMB1 negotiate: some clients send \xFFSMB first to discover SMB2.
            # Respond with SMB2 negotiate error to force protocol upgrade.
            if raw[:4] == b"\xffSMB":
                logger.debug("Received SMB1 negotiate, sending SMB2 upgrade response")
                # SMB2 negotiate response with dialect 0x02FF (wildcard) tells
                # the client to retry with SMB2. But the simplest approach is
                # to just send back a minimal SMB2 negotiate response.
                # The Linux CIFS client with vers=3.0 should NOT send SMB1,
                # but vers=default might. Log and continue.
                continue

            # Handle compound requests with an aggregate response size budget so
            # a compound of many READ/QUERY commands cannot exceed the transport
            # frame limit or allocate unbounded memory in the host process.
            try:
                messages = split_compound(raw)
            except ValueError as exc:
                logger.warning("Closing SMB connection after invalid compound frame: %s", exc)
                break

            if len(messages) * ERROR_RESPONSE_SIZE > max_response_size:
                logger.warning(
                    "Closing SMB connection after over-budget compound (%d commands)",
                    len(messages),
                )
                break

            response_buf = bytearray()
            last_resp_offset: int | None = None
            last_resp_unpadded_end = 0
            last_file_id: bytes = b"\x00" * 16
            last_tree_id: int = 0
            for idx, msg_data in enumerate(messages):
                remaining = len(messages) - 1 - idx
                avail = max_response_size - len(response_buf) - remaining * ERROR_RESPONSE_SIZE
                try:
                    req = parse_request(msg_data)

                    # Compound related operations: inherit FileId/TreeId from
                    # the previous response in the chain
                    if req.header.flags & 0x04:  # SMB2_FLAGS_RELATED_OPERATIONS
                        if req.header.tree_id in (0, 0xFFFFFFFF):
                            req.header.tree_id = last_tree_id
                        # Replace sentinel FileId (0xFFFF...) in payload
                        sentinel = b"\xff" * 16
                        if sentinel in req.payload:
                            req = SMBRequest(
                                header=req.header,
                                payload=req.payload.replace(sentinel, last_file_id, 1),
                                raw=req.raw,
                            )

                    expected_max = _max_expected_response_size(req, pad_to_8=remaining > 0)
                    if expected_max is not None and expected_max > avail:
                        resp = build_error_response(req.header, STATUS_INSUFFICIENT_RESOURCES)
                    else:
                        resp = _dispatch(session, req)
                        wire_len = ((len(resp) + 7) & ~7) if remaining > 0 else len(resp)
                        if wire_len > avail:
                            resp = build_error_response(req.header, STATUS_INSUFFICIENT_RESOURCES)

                    # Track FileId from CREATE responses for compound chains
                    if req.header.command == Command.CREATE and len(resp) >= 64 + 82:
                        status = struct.unpack_from("<I", resp, 8)[0]
                        if status == 0:
                            last_file_id = resp[64 + 64 : 64 + 80]
                    last_tree_id = struct.unpack_from("<I", resp, 36)[0]
                except Exception as e:
                    logger.error("Error processing SMB request: %s", e, exc_info=True)
                    try:
                        from ._protocol import parse_header

                        hdr = parse_header(msg_data)
                        from ._status import STATUS_UNSUCCESSFUL

                        resp = build_error_response(hdr, STATUS_UNSUCCESSFUL)
                    except Exception:
                        if last_resp_offset is not None:
                            del response_buf[last_resp_unpadded_end:]
                            struct.pack_into("<I", response_buf, last_resp_offset + 20, 0)
                        break

                resp_offset = len(response_buf)
                response_buf.extend(resp)
                last_resp_offset = resp_offset
                last_resp_unpadded_end = len(response_buf)
                if remaining > 0:
                    pad = (-len(resp)) & 7
                    if pad:
                        response_buf.extend(b"\x00" * pad)
                    # NextCommand is at offset 20 in SMB2 header
                    struct.pack_into("<I", response_buf, resp_offset + 20, len(resp) + pad)

            if response_buf:
                write_frame_fn(bytes(response_buf))
    finally:
        # Cleanup
        session.close()


def serve_stdio(config: SMBConfig, config_path: str | None = None) -> None:
    """Serve one connection over stdin/stdout (inetd-style).

    Runs until stdin is closed (QEMU terminates the connection).
    """
    _init_io()
    _serve_loop(
        read_frame,
        write_frame,
        config,
        config_path,
        fd_budget=create_server_fd_budget(),
    )


def serve_socket(
    sock: socket.socket,
    config: SMBConfig,
    config_path: str | None = None,
    *,
    max_frame_size: int = MAX_FRAME_SIZE,
    fd_budget: OpenFileBudget | None = None,
) -> None:
    """Serve one connection over a connected socket.

    Runs until the peer closes the socket. Used by the persistent listener
    (TCP on Windows, dedicated Unix socket subprocess on macOS/Linux).
    """
    _serve_loop(
        lambda: read_frame_from_sock(sock, max_frame_size=max_frame_size),
        lambda data: write_frame_to_sock(sock, data),
        config,
        config_path,
        fd_budget=fd_budget,
        max_response_size=max_frame_size,
    )


_TRANSIENT_ACCEPT_ERRNOS = frozenset(
    code
    for name in (
        "EMFILE",
        "ENFILE",
        "ENOBUFS",
        "ENOMEM",
        "ECONNABORTED",
        "EAGAIN",
        "EWOULDBLOCK",
        "EINTR",
    )
    if (code := getattr(errno, name, None)) is not None
)


def _unlink_if_same_socket(sock_path: Path, expected_identity: tuple[int, int]) -> None:
    """Unlink *sock_path* only if it still refers to the socket created by this server."""
    with contextlib.suppress(OSError):
        st = os.lstat(sock_path)
        if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == expected_identity:
            sock_path.unlink()


def serve_unix_socket(
    socket_path: str | Path,
    config: SMBConfig,
    config_path: str | None = None,
    *,
    max_connections: int = 64,
    max_open_fds: int | None = None,
    ready_stream: TextIO | None = None,
    watch_stdin: bool = False,
    install_signal_handlers: bool = False,
) -> None:
    """Serve concurrent SMB3 connections over a private mode-0600 AF_UNIX socket.

    Intended to run inside a dedicated per-sandbox subprocess so SMB frame
    parsing, memory, GIL, and file descriptors stay isolated from the host
    orchestrator process. When ``watch_stdin`` is True, EOF on ``sys.stdin``
    triggers clean shutdown (parent death-pact).
    """
    sock_path = Path(socket_path)
    fd_budget = create_server_fd_budget(max_open_fds)
    stopping = threading.Event()
    conn_lock = threading.Lock()
    active_conns: set[socket.socket] = set()
    conn_threads: set[threading.Thread] = set()

    bound_identity: tuple[int, int] | None = None
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server_sock.bind(str(sock_path))
        bound_st = os.lstat(sock_path)
        bound_identity = (bound_st.st_dev, bound_st.st_ino)
        os.chmod(sock_path, 0o600)
        server_sock.listen(8)
        server_sock.settimeout(0.2)
    except Exception:
        with contextlib.suppress(OSError):
            server_sock.close()
        if bound_identity is not None:
            _unlink_if_same_socket(sock_path, bound_identity)
        raise

    def _request_stop() -> None:
        if stopping.is_set():
            return
        stopping.set()
        with contextlib.suppress(OSError):
            server_sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            server_sock.close()

    last_transient_log = 0.0
    try:
        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            for sig_name in ("SIGTERM", "SIGINT"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    signal.signal(sig, lambda _signum, _frame: _request_stop())

        if watch_stdin:

            def _watch_parent_stdin() -> None:
                try:
                    stdin_buf = sys.stdin.buffer
                    while stdin_buf.read(64):
                        pass
                except Exception:
                    logger.debug(
                        "SMB Unix server stdin watcher failed; shutting down",
                        exc_info=True,
                    )
                finally:
                    _request_stop()

            threading.Thread(
                target=_watch_parent_stdin,
                name="quicksand-smb-stdin-watch",
                daemon=True,
            ).start()

        if ready_stream is not None:
            ready_stream.write("READY\n")
            ready_stream.flush()

        while not stopping.is_set():
            try:
                conn, _addr = server_sock.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if stopping.is_set():
                    break
                if exc.errno in _TRANSIENT_ACCEPT_ERRNOS:
                    now = time.monotonic()
                    if now - last_transient_log >= 5.0:
                        logger.warning(
                            "SMB Unix server accept() hit transient error (%s); retrying",
                            exc,
                        )
                        last_transient_log = now
                    stopping.wait(0.05)
                    continue
                logger.warning("SMB Unix server accept() stopped on error: %s", exc)
                break

            with conn_lock:
                if stopping.is_set() or len(active_conns) >= max_connections:
                    if not stopping.is_set():
                        logger.warning(
                            "SMB Unix server reached max connections (%d); dropping peer",
                            max_connections,
                        )
                    with contextlib.suppress(OSError):
                        conn.close()
                    continue
                active_conns.add(conn)

            def _serve(conn: socket.socket = conn) -> None:
                try:
                    conn_cfg = (
                        SMBConfig.from_json_file(config_path) if config_path is not None else config
                    )
                    serve_socket(
                        conn,
                        conn_cfg,
                        config_path=config_path,
                        fd_budget=fd_budget,
                    )
                except Exception as e:
                    logger.debug("SMB Unix connection handler ended: %s", e)
                finally:
                    with contextlib.suppress(OSError):
                        conn.close()
                    with conn_lock:
                        active_conns.discard(conn)
                        conn_threads.discard(threading.current_thread())

            t = threading.Thread(target=_serve, name="quicksand-smb-conn", daemon=True)
            with conn_lock:
                if stopping.is_set():
                    active_conns.discard(conn)
                    with contextlib.suppress(OSError):
                        conn.close()
                    break
                conn_threads.add(t)
            try:
                t.start()
            except RuntimeError as exc:
                with conn_lock:
                    conn_threads.discard(t)
                    active_conns.discard(conn)
                with contextlib.suppress(OSError):
                    conn.close()
                now = time.monotonic()
                if now - last_transient_log >= 5.0:
                    logger.warning(
                        "SMB Unix server failed to start worker thread (%s); retrying",
                        exc,
                    )
                    last_transient_log = now
                stopping.wait(0.05)
                continue
    finally:
        stopping.set()
        with contextlib.suppress(OSError):
            server_sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            server_sock.close()
        with conn_lock:
            conns_to_close = list(active_conns)
            threads_to_join = list(conn_threads)
        for conn in conns_to_close:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                conn.close()
        join_deadline = time.monotonic() + 2.0
        for t in threads_to_join:
            remaining = join_deadline - time.monotonic()
            if remaining <= 0:
                break
            t.join(timeout=remaining)
        if bound_identity is not None:
            _unlink_if_same_socket(sock_path, bound_identity)
