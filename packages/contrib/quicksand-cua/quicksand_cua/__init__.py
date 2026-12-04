"""quicksand-cua: pre-built browser automation (CUA) VM image for quicksand."""

from __future__ import annotations

from pathlib import Path

from quicksand_core import PackagedImageProvider

from .sandbox import CuaSandbox

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-cua")
except Exception:
    __version__ = "0.0.0"

PACKAGE_DIR = Path(__file__).parent
IMAGES_DIR = PACKAGE_DIR / "images"

# Module-level instance — registered as quicksand.images entry point
image = PackagedImageProvider("quicksand-cua", "quicksand-cua", IMAGES_DIR)


__all__ = [
    "IMAGES_DIR",
    "PACKAGE_DIR",
    "CuaSandbox",
    "__version__",
    "image",
]
