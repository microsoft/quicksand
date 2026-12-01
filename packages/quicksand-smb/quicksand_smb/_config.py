"""Share grants and synchronization shared by config writers and SMB sessions."""

from __future__ import annotations

import json
import os
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path


@contextmanager
def config_lock(path: str | Path | None) -> Iterator[None]:
    """Serialize config publication and authorized I/O across threads and processes."""
    if path is None:
        yield
        return

    # Lock a separate, stable inode: the config itself is atomically replaced.
    # Each acquisition opens its own descriptor so threads also exclude each other.
    with open(f"{path}.lock", "a+b") as lock_file:
        if sys.platform == "win32":
            import msvcrt

            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


@dataclass
class ShareConfig:
    """Configuration for one grant of access to an SMB share."""

    host_path: str
    readonly: bool = False
    generation: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class SMBConfig:
    """Configuration for the SMB3 server."""

    shares: dict[str, ShareConfig] = field(default_factory=dict)

    @classmethod
    def from_json_file(cls, path: str) -> SMBConfig:
        with open(path) as f:
            data = json.load(f)
            stat = os.fstat(f.fileno())

        # Legacy configs have no per-share grant ID. Conservatively revoke their
        # trees on any config-file change, including an identical replacement.
        legacy_generation = (
            f"legacy:{stat.st_dev}:{stat.st_ino}:{stat.st_mtime_ns}:{stat.st_ctime_ns}"
        )
        if not isinstance(data, dict) or not isinstance(data.get("shares", {}), dict):
            raise ValueError("Invalid SMB share configuration")
        shares = {}
        for name, info in data.get("shares", {}).items():
            if isinstance(info, str):
                share = ShareConfig(host_path=info, generation=legacy_generation)
            elif isinstance(info, dict):
                share = ShareConfig(
                    host_path=info["host_path"],
                    readonly=info.get("readonly", False),
                    generation=info.get("generation", legacy_generation),
                )
            else:
                raise ValueError(f"Invalid SMB share configuration for {name}")
            if (
                not isinstance(share.host_path, str)
                or not share.host_path
                or not isinstance(share.readonly, bool)
                or not isinstance(share.generation, str)
                or not share.generation
            ):
                raise ValueError(f"Invalid SMB share configuration for {name}")
            shares[name] = share
        return cls(shares=shares)

    def to_dict(self) -> dict:
        return {
            "shares": {
                name: {
                    "host_path": sc.host_path,
                    "readonly": sc.readonly,
                    "generation": sc.generation,
                }
                for name, sc in self.shares.items()
            }
        }
