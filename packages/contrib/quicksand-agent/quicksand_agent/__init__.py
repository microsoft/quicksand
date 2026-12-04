"""quicksand-agent: pre-built Ubuntu Python agent VM image for quicksand."""

from __future__ import annotations

from pathlib import Path

from quicksand_core import PackagedImageProvider

from .sandbox import AgentSandbox

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-agent")
except Exception:
    __version__ = "0.0.0"

PACKAGE_DIR = Path(__file__).parent
IMAGES_DIR = PACKAGE_DIR / "images"

# Module-level instance — registered as quicksand.images entry point
image = PackagedImageProvider("quicksand-agent", "quicksand-agent", IMAGES_DIR)


__all__ = [
    "IMAGES_DIR",
    "PACKAGE_DIR",
    "AgentSandbox",
    "__version__",
    "image",
]
