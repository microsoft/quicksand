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
        return resolve_packaged_image(self.name, "quicksand-alpine-desktop", _IMAGES_DIR, arch=arch)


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
        budget = float(self.boot_timeout) if timeout is None else float(timeout)
        ticks = max(1, int(budget * 10))
        result = await self.execute(
            "i=0; while [ ! -f /run/quicksand/desktop-ready ] "
            "|| [ ! -S /tmp/.X11-unix/X0 ] "
            "|| [ ! -s /home/quicksand/.Xauthority ]; do "
            f"[ $i -ge {ticks} ] && exit 1; sleep 0.1; i=$((i + 1)); done",
            timeout=max(5.0, budget + 5.0),
        )
        if result.exit_code != 0:
            raise TimeoutError(f"Guest X11 desktop (:0) did not become ready within {budget:.1f}s")

    async def start(self) -> None:
        await super().start()
        if (
            self.config.enable_display
            and self._image is not None
            and self._image.source == "package"
            and self._image.name == "alpine-desktop"
        ):
            try:
                await self.wait_for_desktop()
            except BaseException:
                await self._cleanup()
                raise


__all__ = [
    "AlpineDesktopSandbox",
    "__version__",
]
