"""
Quicksand Agent provides a pre-configured Ubuntu 24.04 Python 3.12 agent
sandbox backed by ``ghcr.io/microsoft/quicksand/agent``.

Quick start:
    import asyncio
    from quicksand import AgentSandbox

    async def main():
        async with AgentSandbox() as sb:
            result = await sb.execute("python3 --version")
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

    __version__ = _get_version("quicksand-agent")
except Exception:
    __version__ = "0.0.0"

DISTRO_VERSION = "24.04"
DEFAULT_IMAGE = ghcr_image_ref("agent", __version__, package_name="quicksand-agent")


class AgentSandbox(Sandbox):
    """Pre-configured Sandbox with Python 3.12, uv, build-essential, and common agent libraries.

    Pulls the matching ``ghcr.io/microsoft/quicksand/agent`` OCI image on first
    use and caches it locally.

    Usage::

        async with AgentSandbox() as sb:
            result = await sb.execute("python3 --version")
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
    "AgentSandbox",
    "__version__",
]
