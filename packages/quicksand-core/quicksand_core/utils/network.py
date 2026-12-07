"""Network utilities for quicksand-core."""

from __future__ import annotations

import socket
from collections.abc import Collection

from .._types import NetworkConstants


def find_free_port(*, exclude: Collection[int] = ()) -> int:
    """Find an available TCP port on localhost, avoiding any ports in *exclude*."""
    excluded = set(exclude)
    if not excluded:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((NetworkConstants.LOCALHOST, 0))
            return s.getsockname()[1]

    held: list[socket.socket] = []
    try:
        for _ in range(len(excluded) + 16):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind((NetworkConstants.LOCALHOST, 0))
            port = s.getsockname()[1]
            if port not in excluded:
                s.close()
                return port
            held.append(s)
    finally:
        for s in held:
            s.close()
    raise RuntimeError("No free TCP ports available outside excluded set")


def find_free_vnc_port(*, exclude: Collection[int] = ()) -> int:
    """Find an available VNC port on localhost (5900-5999).

    QEMU VNC uses display numbers: port = 5900 + display.
    This returns the actual port (5900-5999); callers pass display = port - 5900
    to QEMU's -display vnc=host:display argument.
    """
    excluded = set(exclude)
    for port in range(5900, 6000):
        if port in excluded:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((NetworkConstants.LOCALHOST, port))
                return port
        except OSError:
            continue
    raise RuntimeError("No free VNC ports available in range 5900-5999")
