"""quicksand-smb: Pure-Python SMB3 server for host-guest directory mounts.

The dispatch loop serves a single connection over either transport:

- stdin/stdout (inetd-style), spawned per-connection by QEMU's guestfwd
  mechanism (macOS/Linux), via :func:`serve_stdio`; or
- a connected socket, used by a persistent loopback TCP listener (Windows),
  via :func:`serve_socket`.

No auth, no external deps.

Usage:
    python -m quicksand_smb --config /path/to/config.json

Public API:
    ShareConfig   — per-share grant configuration
    SMBConfig     — share configuration
    config_lock   — shared lock for config updates and SMB operations
    serve_stdio   — serve one connection over stdin/stdout
    serve_socket  — serve one connection over a connected socket
"""

from __future__ import annotations

import logging
import socket
import struct
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from pathlib import Path

from ._config import ShareConfig, SMBConfig, config_lock
from ._files import (
    HandleManager,
    OpenFileBudget,
    handle_close,
    handle_create,
    handle_flush,
    handle_read,
    handle_write,
)
from ._ioctl import handle_ioctl
from ._negotiate import NegotiateState, handle_negotiate, handle_session_setup
from ._protocol import (
    MAX_FRAME_SIZE,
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
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER,
    STATUS_NETWORK_NAME_DELETED,
    STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS,
)
from ._tree import handle_tree_connect, handle_tree_disconnect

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


def _serve_loop(
    read_frame_fn: Callable[[], bytes],
    write_frame_fn: Callable[[bytes], None],
    config: SMBConfig,
    config_path: str | None = None,
    fd_budget: OpenFileBudget | None = None,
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

            logger.debug("Frame: %d bytes, hex=%s", len(raw), raw.hex())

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

            # Handle compound requests
            messages = split_compound(raw)

            responses: list[bytes] = []
            last_file_id: bytes = b"\x00" * 16
            last_tree_id: int = 0
            for msg_data in messages:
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

                    resp = _dispatch(session, req)
                    responses.append(resp)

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

                        responses.append(build_error_response(hdr, STATUS_UNSUCCESSFUL))
                    except Exception:
                        break

            # Write compound response
            if len(responses) == 1:
                write_frame_fn(responses[0])
            elif responses:
                # Chain responses: set NextCommand in headers
                parts = []
                for i, resp in enumerate(responses):
                    if i < len(responses) - 1:
                        # Pad to 8-byte alignment and set NextCommand
                        padded_len = (len(resp) + 7) & ~7
                        resp = resp.ljust(padded_len, b"\x00")
                        # NextCommand is at offset 20 in SMB2 header
                        ba = bytearray(resp)
                        struct.pack_into("<I", ba, 20, padded_len)
                        resp = bytes(ba)
                    parts.append(resp)
                write_frame_fn(b"".join(parts))
    finally:
        # Cleanup
        session.close()


def serve_stdio(config: SMBConfig, config_path: str | None = None) -> None:
    """Serve one connection over stdin/stdout (inetd-style).

    Runs until stdin is closed (QEMU terminates the connection).
    """
    _init_io()
    _serve_loop(read_frame, write_frame, config, config_path)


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
    (TCP on Windows, Unix domain socket on macOS/Linux).
    """
    _serve_loop(
        lambda: read_frame_from_sock(sock, max_frame_size=max_frame_size),
        lambda data: write_frame_to_sock(sock, data),
        config,
        config_path,
        fd_budget=fd_budget,
    )
