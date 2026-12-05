"""
Quicksand Ubuntu bundles a pre-built Ubuntu 24.04 VM image for the quicksand
agent harness. No downloads required after installation.

Ubuntu is ideal for AI agents that need a full Linux environment with the apt
package manager and broad software compatibility.

Quick start:
    import asyncio
    from quicksand import UbuntuSandbox

    async def main():
        async with UbuntuSandbox() as sb:
            result = await sb.execute("cat /etc/os-release")
            print(result.stdout)

    asyncio.run(main())

Or with custom configuration:
    from quicksand import UbuntuSandbox

    async with UbuntuSandbox(memory="4G", cpus=4) as sb:
        result = await sb.execute("cat /etc/os-release")
"""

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
    """Pre-configured Sandbox using the bundled Ubuntu image.

    Usage::

        async with UbuntuSandbox() as sb:
            result = await sb.execute("cat /etc/os-release")

        async with UbuntuSandbox(save="my-env") as sb:
            await sb.execute("pip install numpy")

        async with UbuntuSandbox(image="my-env") as sb:
            await sb.execute("python3 -c 'import numpy'")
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
