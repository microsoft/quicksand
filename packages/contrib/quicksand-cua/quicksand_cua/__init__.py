"""quicksand-cua: pre-built browser automation (CUA) VM image for quicksand."""

from __future__ import annotations

from pathlib import Path

from quicksand_core import ResolvedImage, resolve_packaged_image

from .sandbox import CuaSandbox

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-cua")
except Exception:
    __version__ = "0.0.0"

PACKAGE_DIR = Path(__file__).parent
IMAGES_DIR = PACKAGE_DIR / "images"


class _CuaSandboxImageProvider:
    """ImageProvider for the bundled quicksand-cua pristine image."""

    name = "quicksand-cua"
    type = "pristine"
    images_dir = IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name, "quicksand-cua", IMAGES_DIR, arch=arch, require_manifest=True
        )


# Module-level instance — registered as quicksand.images entry point
image = _CuaSandboxImageProvider()


__all__ = [
    "IMAGES_DIR",
    "PACKAGE_DIR",
    "CuaSandbox",
    "__version__",
    "image",
]
