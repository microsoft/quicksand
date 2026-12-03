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
    from quicksand import Sandbox

    async with Sandbox(image="ubuntu", memory="4G", cpus=4) as sb:
        result = await sb.execute("cat /etc/os-release")
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import ResolvedImage, Sandbox, resolve_packaged_image
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-ubuntu")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "24.04"

_PACKAGE_DIR = Path(__file__).parent
_IMAGES_DIR = _PACKAGE_DIR / "images"
_DOCKER_DIR = _PACKAGE_DIR / "docker"


class _UbuntuImageProvider:
    """ImageProvider for the bundled Ubuntu pristine image."""

    name = "ubuntu"
    type = "pristine"
    images_dir = _IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name,
            "quicksand-ubuntu",
            _IMAGES_DIR,
            arch=arch,
            filename=f"ubuntu-{DISTRO_VERSION}-{{arch}}.qcow2",
            require_manifest=True,
        )


# Module-level instance — registered as quicksand.images entry point
image = _UbuntuImageProvider()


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
        image: str = "ubuntu",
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
    "DISTRO_VERSION",
    "UbuntuSandbox",
    "__version__",
]
