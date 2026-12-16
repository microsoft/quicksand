"""Bundled Ubuntu 24.04 VM image package for Quicksand."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import PackagedImageProvider, Sandbox
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-ubuntu")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "24.04"
DEFAULT_IMAGE = "pypi://quicksand-ubuntu"

_IMAGES_DIR = Path(__file__).parent / "images"

# Module-level instance — registered as quicksand.images entry point
image = PackagedImageProvider("ubuntu", "quicksand-ubuntu", _IMAGES_DIR)


class UbuntuSandbox(Sandbox):
    """Pre-configured Sandbox using the bundled Ubuntu 24.04 image.

    Usage::

        from quicksand import NetworkPolicy, UbuntuSandbox

        async with UbuntuSandbox() as sb:
            result = await sb.execute("cat /etc/os-release")

        async with UbuntuSandbox(network=NetworkPolicy.public(), save="my-env") as sb:
            await sb.execute("apt-get update && apt-get install -y python3-numpy")
    """

    def __init__(
        self,
        *,
        image: str = DEFAULT_IMAGE,
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        workspace: str | Path | None = None,
        **kwargs: Unpack[SandboxConfigParams],
    ) -> None:
        super().__init__(
            image=image,
            progress_callback=progress_callback,
            save=save,
            workspace=workspace,
            **kwargs,
        )


__all__ = [
    "DEFAULT_IMAGE",
    "DISTRO_VERSION",
    "UbuntuSandbox",
    "__version__",
    "image",
]
