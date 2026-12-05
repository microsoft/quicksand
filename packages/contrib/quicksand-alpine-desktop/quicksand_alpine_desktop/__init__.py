"""
Quicksand Alpine Desktop provides a pre-configured Alpine Linux 3.23 Xfce4 +
Chromium desktop sandbox backed by ``ghcr.io/microsoft/quicksand/alpine-desktop``.

Quick start:
    import asyncio
    from quicksand import AlpineDesktopSandbox, Key

    async def main():
        async with AlpineDesktopSandbox() as sb:
            await sb.screenshot("desktop.png")
            await sb.type_text("hello world")
            await sb.press_key(Key.RET)
            result = await sb.execute("cat /etc/os-release")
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

    __version__ = _get_version("quicksand-alpine-desktop")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "3.23"
DEFAULT_IMAGE = ghcr_image_ref(
    "alpine-desktop", __version__, package_name="quicksand-alpine-desktop"
)


class AlpineDesktopSandbox(Sandbox):
    """Pre-configured Sandbox with an Alpine Linux Xfce4 desktop.

    Pulls the matching ``ghcr.io/microsoft/quicksand/alpine-desktop`` OCI image
    on first use and caches it locally. Both ``execute()`` and GUI input
    (``screenshot()``, ``type_text()``, ``click()``) work out of the box.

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
        image: str = DEFAULT_IMAGE,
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
            check_boot_hook=True,
        )


__all__ = [
    "DEFAULT_IMAGE",
    "DISTRO_VERSION",
    "AlpineDesktopSandbox",
    "__version__",
]
