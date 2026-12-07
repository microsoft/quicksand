"""Bundled Alpine Linux 3.23 VM image package for Quicksand."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import PackagedImageProvider, Sandbox
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-alpine")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "3.23"
DEFAULT_IMAGE = "pypi://quicksand-alpine"

_IMAGES_DIR = Path(__file__).parent / "images"

# Module-level instance — registered as quicksand.images entry point
image = PackagedImageProvider("alpine", "quicksand-alpine", _IMAGES_DIR)


class AlpineSandbox(Sandbox):
    """Pre-configured Sandbox using the bundled Alpine Linux 3.23 image (~8 MB wheel).

    Usage::

        from quicksand import AlpineSandbox, NetworkPolicy

        async with AlpineSandbox() as sb:
            result = await sb.execute("cat /etc/alpine-release")

        async with AlpineSandbox(network=NetworkPolicy.public(), save="my-env") as sb:
            await sb.execute("apk add python3")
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
    "AlpineSandbox",
    "__version__",
    "image",
]
