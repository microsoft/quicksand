"""quicksand-agent: pre-built Ubuntu Python agent VM image for quicksand."""

from __future__ import annotations

from pathlib import Path

from quicksand_core import ResolvedImage, resolve_packaged_image

from .sandbox import AgentSandbox

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-agent")
except Exception:
    __version__ = "0.0.0"

PACKAGE_DIR = Path(__file__).parent
IMAGES_DIR = PACKAGE_DIR / "images"


class _AgentSandboxImageProvider:
    """ImageProvider for the bundled quicksand-agent pristine image."""

    name = "quicksand-agent"
    type = "pristine"
    images_dir = IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name, "quicksand-agent", IMAGES_DIR, arch=arch, require_manifest=True
        )


# Module-level instance — registered as quicksand.images entry point
image = _AgentSandboxImageProvider()


__all__ = [
    "IMAGES_DIR",
    "PACKAGE_DIR",
    "AgentSandbox",
    "__version__",
    "image",
]
