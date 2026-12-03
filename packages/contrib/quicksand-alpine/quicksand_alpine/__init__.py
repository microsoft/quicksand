"""
Quicksand Alpine bundles a pre-built Alpine Linux 3.23 VM image for the quicksand
agent harness. No downloads required after installation.

Alpine is lightweight (~8 MB wheel vs ~48 MB for Ubuntu, both sharing the
~15 MB quicksand-kernel) and boots quickly. It uses the apk package manager
instead of apt.

Quick start:
    import asyncio
    from quicksand import AlpineSandbox

    async def main():
        async with AlpineSandbox() as sb:
            result = await sb.execute("cat /etc/os-release")
            print(result.stdout)

    asyncio.run(main())

Or with custom configuration:
    from quicksand import Sandbox

    async with Sandbox(image="alpine", memory="512M", cpus=2) as sb:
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

    __version__ = _get_version("quicksand-alpine")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "3.23"

_PACKAGE_DIR = Path(__file__).parent
_IMAGES_DIR = _PACKAGE_DIR / "images"
_DOCKER_DIR = _PACKAGE_DIR / "docker"


class _AlpineImageProvider:
    """ImageProvider for the bundled Alpine pristine image."""

    name = "alpine"
    type = "pristine"
    images_dir = _IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name,
            "quicksand-alpine",
            _IMAGES_DIR,
            arch=arch,
            filename=f"alpine-{DISTRO_VERSION}-{{arch}}.qcow2",
            require_manifest=True,
        )


# Module-level instance — registered as quicksand.images entry point
image = _AlpineImageProvider()


class AlpineSandbox(Sandbox):
    """Pre-configured Sandbox using the bundled Alpine image.

    Alpine Linux is lightweight (~8 MB wheel + shared quicksand-kernel) and
    boots faster than Ubuntu.

    Usage::

        async with AlpineSandbox() as sb:
            result = await sb.execute("cat /etc/alpine-release")

        async with AlpineSandbox(save="my-env") as sb:
            await sb.execute("apk add python3")

        async with AlpineSandbox(image="my-env") as sb:
            await sb.execute("python3 --version")
    """

    def __init__(
        self,
        *,
        image: str = "alpine",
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
    "AlpineSandbox",
    "__version__",
]
