"""
Quicksand Alpine Desktop bundles a minimal Alpine Linux VM with Xfce4 desktop.

Lightweight pristine rootfs booted with quicksand-kernel — both execute() and
GUI input (screenshot/type_text/click) work.

Quick start:
    import asyncio
    from quicksand import Key
    from quicksand_alpine_desktop import AlpineDesktopSandbox

    async def main():
        async with AlpineDesktopSandbox() as sb:
            await sb.screenshot("desktop.png")
            await sb.type_text("hello world")
            await sb.press_key(Key.RET)
            result = await sb.execute("cat /etc/os-release")

    asyncio.run(main())
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import ResolvedImage, Sandbox, resolve_packaged_image
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-alpine-desktop")
except Exception:
    __version__ = "0.0.0"

_PACKAGE_DIR = Path(__file__).parent
_IMAGES_DIR = _PACKAGE_DIR / "images"


class _AlpineDesktopImageProvider:
    """ImageProvider for the bundled Alpine Desktop pristine image."""

    name = "alpine-desktop"
    type = "pristine"
    images_dir = _IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name, "quicksand-alpine-desktop", _IMAGES_DIR, arch=arch, require_manifest=True
        )


# Module-level instance — registered as quicksand.images entry point
image = _AlpineDesktopImageProvider()


class AlpineDesktopSandbox(Sandbox):
    """Pre-configured Sandbox with an Alpine Linux Xfce4 desktop.

    Lightweight alternative to UbuntuDesktopSandbox with full guest agent
    support (execute() and GUI input work).

    Usage::

        async with AlpineDesktopSandbox() as sb:
            await sb.screenshot("boot.png")
            await sb.type_text("hello")
            await sb.press_key(Key.RET)
            result = await sb.execute("uname -a")
    """

    def __init__(
        self,
        *,
        image: str = "alpine-desktop",
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        workspace: str | Path | None = None,
        **kwargs: Unpack[SandboxConfigParams],
    ) -> None:
        kwargs.setdefault("memory", "1G")
        kwargs.setdefault("cpus", 2)
        kwargs.setdefault("enable_display", True)
        super().__init__(
            image=image,
            progress_callback=progress_callback,
            save=save,
            workspace=workspace,
            **kwargs,
        )

    async def wait_for_desktop(self, timeout: float | None = None) -> None:
        """Wait until the guest Xfce desktop session on :0 is ready."""
        await self._wait_for_shipped_desktop(
            timeout=timeout,
            check_boot_hook=self._image is not None and self._image.base_chain_len is not None,
        )


__all__ = [
    "AlpineDesktopSandbox",
    "__version__",
]
