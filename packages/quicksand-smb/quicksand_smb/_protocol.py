"""SMB3 binary protocol: NetBIOS framing, header parsing, and command dispatch.

All SMB3 messages are prefixed with a 4-byte NetBIOS session service header
(big-endian length), followed by the SMB3 header (64 bytes) and command payload.

Reference: [MS-SMB2] Sections 2.2.1 (header) and 2.2.3 (negotiate).
"""

from __future__ import annotations

import os
import socket
import struct
import sys
from dataclasses import dataclass
from enum import IntEnum

# SMB2/3 magic: 0xFE 'S' 'M' 'B'
SMB2_MAGIC = b"\xfeSMB"

# Header flags
SMB2_FLAGS_SERVER_TO_REDIR = 0x00000001
SMB2_FLAGS_RELATED_OPERATIONS = 0x00000004

# Header size
SMB2_HEADER_SIZE = 64

# Default credits to grant per response
DEFAULT_CREDITS = 256

# Maximum NetBIOS-framed SMB message size accepted from a peer or materialized
# as a (potentially compound) response (4 MiB). Well above MAX_READ_SIZE /
# MAX_WRITE_SIZE (1 MiB) + headers/compound frames and strictly below the 24-bit
# Direct TCP transport limit (16 MiB - 1), preventing a guest from triggering
# unbounded allocations in an in-process host server.
MAX_FRAME_SIZE = 4 * 1024 * 1024
MAX_RESPONSE_FRAME_SIZE = MAX_FRAME_SIZE
_NETBIOS_MAX_FRAME_SIZE = 0x00FFFFFF

# Exact byte length of build_error_response() (64-byte header + 8-byte body,
# already 8-byte aligned for compound responses).
ERROR_RESPONSE_SIZE = SMB2_HEADER_SIZE + 8

# Read frames in bounded chunks so declaring a large length without sending
# data does not pre-allocate a multi-megabyte buffer per call.
_READ_CHUNK_SIZE = 65536


class Command(IntEnum):
    NEGOTIATE = 0x0000
    SESSION_SETUP = 0x0001
    LOGOFF = 0x0002
    TREE_CONNECT = 0x0003
    TREE_DISCONNECT = 0x0004
    CREATE = 0x0005
    CLOSE = 0x0006
    FLUSH = 0x0007
    READ = 0x0008
    WRITE = 0x0009
    LOCK = 0x000A
    IOCTL = 0x000B
    CANCEL = 0x000C
    ECHO = 0x000D
    QUERY_DIRECTORY = 0x000E
    CHANGE_NOTIFY = 0x000F
    QUERY_INFO = 0x0010
    SET_INFO = 0x0011


@dataclass
class SMBHeader:
    """Parsed SMB2/3 sync header."""

    credit_charge: int
    status: int
    command: int
    credit_request: int
    flags: int
    next_command: int
    message_id: int
    tree_id: int
    session_id: int


@dataclass
class SMBRequest:
    """A single SMB request: header + raw payload (everything after header)."""

    header: SMBHeader
    payload: bytes  # bytes after the 64-byte header
    raw: bytes  # full raw message including header


# ---------------------------------------------------------------------------
# I/O: read/write on stdin/stdout in binary mode
# ---------------------------------------------------------------------------

_stdin_fd: int = -1
_stdout_fd: int = -1


def _init_io() -> None:
    """Grab raw file descriptors for binary I/O."""
    global _stdin_fd, _stdout_fd
    _stdin_fd = sys.stdin.buffer.fileno()
    _stdout_fd = sys.stdout.buffer.fileno()


def _read_exactly(n: int) -> bytes:
    """Read exactly n bytes from stdin, or raise EOFError."""
    buf = bytearray()
    while len(buf) < n:
        chunk = os.read(_stdin_fd, min(n - len(buf), _READ_CHUNK_SIZE))
        if not chunk:
            raise EOFError("stdin closed")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(max_frame_size: int = MAX_FRAME_SIZE) -> bytes:
    """Read one NetBIOS-framed SMB message from stdin."""
    length_bytes = _read_exactly(4)
    length = struct.unpack(">I", length_bytes)[0]
    if length == 0 or length > max_frame_size:
        raise ValueError(f"SMB frame length {length} outside allowed range 1..{max_frame_size}")
    return _read_exactly(length)


def write_frame(data: bytes) -> None:
    """Write one NetBIOS-framed SMB message to stdout."""
    if len(data) > _NETBIOS_MAX_FRAME_SIZE:
        raise ValueError(f"SMB response frame length {len(data)} exceeds NetBIOS limit")
    header = struct.pack(">I", len(data))
    os.write(_stdout_fd, header + data)


# ---------------------------------------------------------------------------
# I/O: read/write over a connected socket
#
# Used when the server runs as a persistent listener (Windows TCP or POSIX
# Unix socket) rather than inetd-style over stdin/stdout. ``os.read``/``os.write``
# cannot be used on a socket fd on Windows ("Bad file descriptor"), so these go
# through the socket's own ``recv``/``sendall``.
# ---------------------------------------------------------------------------


def _read_exactly_sock(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from *sock*, or raise EOFError on close."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), _READ_CHUNK_SIZE))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_frame_from_sock(sock: socket.socket, max_frame_size: int = MAX_FRAME_SIZE) -> bytes:
    """Read one NetBIOS-framed SMB message from *sock*."""
    length_bytes = _read_exactly_sock(sock, 4)
    length = struct.unpack(">I", length_bytes)[0]
    if length == 0 or length > max_frame_size:
        raise ValueError(f"SMB frame length {length} outside allowed range 1..{max_frame_size}")
    return _read_exactly_sock(sock, length)


def write_frame_to_sock(sock: socket.socket, data: bytes) -> None:
    """Write one NetBIOS-framed SMB message to *sock*."""
    if len(data) > _NETBIOS_MAX_FRAME_SIZE:
        raise ValueError(f"SMB response frame length {len(data)} exceeds NetBIOS limit")
    header = struct.pack(">I", len(data))
    sock.sendall(header + data)


# ---------------------------------------------------------------------------
# Header parsing / building
# ---------------------------------------------------------------------------

# SMB2 sync header layout (64 bytes):
#   4s  ProtocolId        (\xfeSMB)
#   H   StructureSize     (64)
#   H   CreditCharge
#   I   Status
#   H   Command
#   H   CreditRequest/Response
#   I   Flags
#   I   NextCommand
#   Q   MessageId
#   I   Reserved (sync: ProcessId)
#   I   TreeId
#   Q   SessionId
#   16s Signature
_HEADER_FMT = "<4sHHIHHIIQIIQ16s"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)  # 64
assert _HEADER_SIZE == SMB2_HEADER_SIZE


def parse_header(data: bytes) -> SMBHeader:
    """Parse a 64-byte SMB2/3 sync header."""
    (
        magic,
        _struct_size,
        credit_charge,
        status,
        command,
        credit_request,
        flags,
        next_command,
        message_id,
        _reserved,
        tree_id,
        session_id,
        _signature,
    ) = struct.unpack_from(_HEADER_FMT, data)
    if magic != SMB2_MAGIC:
        raise ValueError(f"Bad SMB2 magic: {magic!r}")
    return SMBHeader(
        credit_charge=credit_charge,
        status=status,
        command=command,
        credit_request=credit_request,
        flags=flags,
        next_command=next_command,
        message_id=message_id,
        tree_id=tree_id,
        session_id=session_id,
    )


def build_response_header(
    req: SMBHeader,
    status: int,
    payload_size: int,
    session_id: int | None = None,
    tree_id: int | None = None,
) -> bytes:
    """Build a 64-byte SMB3 response header."""
    return struct.pack(
        _HEADER_FMT,
        SMB2_MAGIC,
        64,  # StructureSize
        req.credit_charge or 1,
        status,
        req.command,
        DEFAULT_CREDITS,  # CreditResponse
        SMB2_FLAGS_SERVER_TO_REDIR | (req.flags & SMB2_FLAGS_RELATED_OPERATIONS),
        0,  # NextCommand (set later for compound)
        req.message_id,
        0,  # Reserved
        tree_id if tree_id is not None else req.tree_id,
        session_id if session_id is not None else req.session_id,
        b"\x00" * 16,  # Signature (no signing)
    )


def build_error_response(req: SMBHeader, status: int) -> bytes:
    """Build a minimal error response (header + 9-byte error body)."""
    # SMB2 ERROR Response: StructureSize(9), ErrorContextCount(0), Reserved(0),
    # ByteCount(0), ErrorData(empty)
    header = build_response_header(req, status, 9)
    body = struct.pack("<HBxI", 9, 0, 0)  # StructureSize=9, ErrorContextCount=0, ByteCount=0
    return header + body


# ---------------------------------------------------------------------------
# Compound request splitting
# ---------------------------------------------------------------------------


def split_compound(data: bytes) -> list[bytes]:
    """Split a compound SMB message into individual requests."""
    messages: list[bytes] = []
    offset = 0
    while offset < len(data):
        if offset + SMB2_HEADER_SIZE > len(data):
            raise ValueError("Truncated SMB2 message in compound frame")
        next_command = struct.unpack_from("<I", data, offset + 20)[0]  # NextCommand at offset 20
        if next_command == 0:
            messages.append(data[offset:])
            break
        # MS-SMB2 §3.2.4.1.4: NextCommand must point to an 8-byte-aligned
        # subsequent SMB2 header within the compound frame.
        if (
            next_command < SMB2_HEADER_SIZE
            or next_command % 8 != 0
            or offset + next_command + SMB2_HEADER_SIZE > len(data)
        ):
            raise ValueError(
                f"Invalid SMB2 NextCommand offset {next_command} at offset {offset} "
                f"(frame length {len(data)})"
            )
        messages.append(data[offset : offset + next_command])
        offset += next_command
    return messages


def parse_request(data: bytes) -> SMBRequest:
    """Parse raw message bytes into an SMBRequest."""
    header = parse_header(data)
    payload = data[SMB2_HEADER_SIZE:]
    return SMBRequest(header=header, payload=payload, raw=data)
