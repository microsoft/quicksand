"""
Quicksand CUA provides a pre-configured Ubuntu 24.04 browser automation (CUA)
sandbox with Playwright, Chromium, Xvfb, x11vnc, and noVNC, backed by
``ghcr.io/microsoft/quicksand/cua``.

Quick start:
    import asyncio
    from quicksand import CuaSandbox

    async def main():
        async with CuaSandbox() as sb:
            result = await sb.execute("echo hello")
            print(result.stdout)

    asyncio.run(main())
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import Sandbox, ghcr_image_ref
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-cua")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "24.04"
DEFAULT_IMAGE = ghcr_image_ref("cua", __version__, package_name="quicksand-cua")


class CuaSandbox(Sandbox):
    """Pre-configured Sandbox with Playwright, Chromium, Xvfb, x11vnc, and noVNC.

    Pulls the matching ``ghcr.io/microsoft/quicksand/cua`` OCI image on first
    use and caches it locally.

    Usage::

        async with CuaSandbox() as sb:
            result = await sb.execute("echo hello")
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
    "CuaSandbox",
    "__version__",
]
