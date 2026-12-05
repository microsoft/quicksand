"""Unix domain socket peer-credential helpers for host sidecar cleanup."""

from __future__ import annotations

import contextlib
import os
import socket
import stat
import struct
import sys
from pathlib import Path

_DARWIN_SOL_LOCAL = 0
_DARWIN_LOCAL_PEERPID = 0x002


def probe_listening_socket_identity(socket_path: Path, expected_pid: int) -> tuple[int, int] | None:
    """Verify via kernel peer credentials that ``expected_pid`` owns ``socket_path``.

    Used when a sidecar startup is cancelled or times out before READY so
    ``stop()`` can clean up a Unix socket bound by our child without ever
    unlinking a pre-existing file or an unverified replacement socket.
    """
    if sys.platform == "win32" or expected_pid <= 0:
        return None
    try:
        st_before = os.lstat(socket_path)
    except OSError:
        return None
    if not stat.S_ISSOCK(st_before.st_mode):
        return None

    probe: socket.socket | None = None
    try:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        probe.connect(str(socket_path))
        if sys.platform == "darwin":
            raw = probe.getsockopt(_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERPID, 4)
            (peer_pid,) = struct.unpack("i", raw)
        elif sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", 17)
            raw = probe.getsockopt(socket.SOL_SOCKET, so_peercred, 12)
            peer_pid, _, _ = struct.unpack("3i", raw)
        else:
            return None
    except OSError:
        return None
    finally:
        if probe is not None:
            with contextlib.suppress(OSError):
                probe.close()

    if peer_pid != expected_pid:
        return None
    try:
        st_after = os.lstat(socket_path)
    except OSError:
        return None
    if not stat.S_ISSOCK(st_after.st_mode) or (st_after.st_dev, st_after.st_ino) != (
        st_before.st_dev,
        st_before.st_ino,
    ):
        return None
    return (st_before.st_dev, st_before.st_ino)
