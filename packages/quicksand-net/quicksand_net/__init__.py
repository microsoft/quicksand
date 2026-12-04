"""Quicksand Net bundles the host-side userspace network stack binary for policy enforcement."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

logger = logging.getLogger("quicksand.net")

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-net")
except Exception:
    __version__ = "0.0.0"

_PACKAGE_DIR = Path(__file__).parent
_BIN_DIR = _PACKAGE_DIR / "bin"
_BINARY_NAME = "quicksand-net.exe" if sys.platform == "win32" else "quicksand-net"


def get_binary_path() -> Path:
    """Return the path to the ``quicksand-net`` executable.

    Resolution order:
    1. ``QUICKSAND_NET_BIN`` environment variable override
    2. Bundled binary inside ``quicksand_net/bin/``
    3. ``quicksand-net`` on ``PATH``

    Raises:
        FileNotFoundError: If no executable can be located.
    """
    override = os.environ.get("QUICKSAND_NET_BIN")
    if override:
        path = Path(os.path.abspath(override))
        if path.is_file():
            return path
        raise FileNotFoundError(f"QUICKSAND_NET_BIN points to a missing file: {path}")

    bundled = _BIN_DIR / _BINARY_NAME
    if bundled.is_file():
        return bundled

    on_path = shutil.which(_BINARY_NAME) or shutil.which("quicksand-net")
    if on_path:
        resolved = Path(on_path)
        logger.warning(
            "Bundled quicksand-net binary not found at %s; falling back to %s from PATH "
            "(set QUICKSAND_NET_BIN to override explicitly)",
            bundled,
            resolved,
        )
        return resolved

    raise FileNotFoundError(
        f"quicksand-net binary not found at {bundled} or on PATH. "
        "Install with `pip install quick-sandbox[net]` (or `quicksand-net`), "
        "or build locally from packages/quicksand-net with "
        "`CGO_ENABLED=0 go build -o quicksand_net/bin/quicksand-net ./cmd/quicksand-net`."
    )


def build_binary() -> Path:
    """Build ``quicksand-net`` into ``quicksand_net/bin/`` from a source checkout."""
    source_root = _PACKAGE_DIR.parent
    if not (source_root / "go.mod").is_file():
        raise FileNotFoundError(f"Go source module not found under {source_root}")

    go_bin = shutil.which("go")
    if not go_bin:
        raise FileNotFoundError("Go toolchain not found on PATH")

    _BIN_DIR.mkdir(parents=True, exist_ok=True)
    dest = _BIN_DIR / _BINARY_NAME
    env = {**os.environ, "CGO_ENABLED": "0", "GOTOOLCHAIN": "auto"}
    # Build into a sibling temporary directory then atomically replace dest so Go
    # never refuses to overwrite an existing macOS universal2 fat binary.
    with tempfile.TemporaryDirectory(prefix=".quicksand-net-build-", dir=_BIN_DIR) as tmp_dir:
        tmp_path = Path(tmp_dir) / _BINARY_NAME
        subprocess.run(
            [
                go_bin,
                "build",
                "-trimpath",
                "-ldflags=-s -w",
                "-o",
                str(tmp_path),
                "./cmd/quicksand-net",
            ],
            cwd=source_root,
            env=env,
            check=True,
        )
        os.replace(tmp_path, dest)
    return dest


__all__ = ["__version__", "build_binary", "get_binary_path"]
