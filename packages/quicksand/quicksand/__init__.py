"""
Quicksand lets you boot any OCI or Docker container image in a real
hardware-isolated Linux VM on macOS, Windows, or Linux. Install directly from
PyPI. No Docker daemon and no root required. Pre-built Alpine and Ubuntu
images are also available.

Quick start with any container image (pip install quick-sandbox):
    import asyncio
    from quicksand import Sandbox

    async def main():
        async with Sandbox(image="docker://python:3.12-slim") as sb:
            result = await sb.execute("python3 --version")
            print(result.stdout)

    asyncio.run(main())

Or with pre-built Alpine (pip install 'quick-sandbox[alpine]'):
    from quicksand import Sandbox

    async with Sandbox(image="alpine") as sb:
        result = await sb.execute("cat /etc/os-release")

Install extras:
    pip install quick-sandbox            # Bundled QEMU + shared kernel (boots any OCI image)
    pip install 'quick-sandbox[alpine]'  # Add bundled Alpine image (~8 MB wheel, fastest boot)
    pip install 'quick-sandbox[ubuntu]'  # Add bundled Ubuntu image (~48 MB wheel)
    pip install 'quick-sandbox[dev]'     # Build custom Dockerfiles and export images
"""

# Re-export everything from quicksand-core
from quicksand_core import (
    OS,
    Accelerator,
    AcceleratorStatus,
    Architecture,
    BootTiming,
    EgressRule,
    ExecuteResult,
    Forward,
    Guest,
    Host,
    ImageConfig,
    IngressBinding,
    IngressRule,
    Key,
    MachineType,
    Mount,
    MountType,
    NetworkController,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    NetworkRule,
    OciImageRef,
    PlatformConfig,
    PortForward,
    RuleAction,
    RuntimeInfo,
    Sandbox,
    SandboxConfig,
    SandboxConfigParams,
    SandboxUser,
    SaveManifest,
    detect_accelerator,
    ensure_runtime,
    get_accelerator,
    get_machine_type,
    get_platform_config,
    get_runtime,
    inspect_qsi,
    install_qemu,
    is_oci_ref,
    is_qsi_path,
    is_runtime_available,
    pack_qsi,
    parse_oci_ref,
    pull_oci_image,
    unpack_qsi,
)

from quicksand.cli.install import install


class _MissingOptionalSandbox:
    """Placeholder for optional sandbox types that aren't installed."""

    def __init__(self, install_extra: str, sandbox_type: str):
        self._install_extra = install_extra
        self._sandbox_type = sandbox_type

    def __call__(self, *args, **kwargs):
        raise ImportError(
            f"{self._sandbox_type} requires the '{self._install_extra}' extra.\n"
            f"Install with: pip install 'quick-sandbox[{self._install_extra}]'"
        )

    def __repr__(self):
        return f"<{self._sandbox_type}: not installed>"


# Conditionally import image extras if available
try:
    from quicksand_ubuntu import UbuntuSandbox
except ImportError:
    UbuntuSandbox = _MissingOptionalSandbox("ubuntu", "UbuntuSandbox")  # type: ignore[misc, assignment]  # ty: ignore[invalid-assignment]

try:
    from quicksand_alpine import AlpineSandbox
except ImportError:
    AlpineSandbox = _MissingOptionalSandbox("alpine", "AlpineSandbox")  # type: ignore[misc, assignment]  # ty: ignore[invalid-assignment]

try:
    from quicksand_alpine_desktop import AlpineDesktopSandbox
except ImportError:
    AlpineDesktopSandbox = _MissingOptionalSandbox("alpine-desktop", "AlpineDesktopSandbox")  # type: ignore[misc, assignment]  # ty: ignore[invalid-assignment]

try:
    from quicksand_ubuntu_desktop import UbuntuDesktopSandbox
except ImportError:
    UbuntuDesktopSandbox = _MissingOptionalSandbox("ubuntu-desktop", "UbuntuDesktopSandbox")  # type: ignore[misc, assignment]  # ty: ignore[invalid-assignment]

__all__ = [  # noqa: RUF022
    # Core
    "Sandbox",
    "SandboxConfig",
    "SandboxConfigParams",
    "SandboxUser",
    "Mount",
    "MountType",
    "Forward",
    "Host",
    "Guest",
    "PortForward",
    "ExecuteResult",
    # Boot timing
    "BootTiming",
    # Save
    "SaveManifest",
    # Portable .qsi images
    "pack_qsi",
    "unpack_qsi",
    "inspect_qsi",
    "is_qsi_path",
    # Dockerless OCI images
    "OciImageRef",
    "is_oci_ref",
    "parse_oci_ref",
    "pull_oci_image",
    # Runtime management
    "get_runtime",
    "RuntimeInfo",
    "is_runtime_available",
    "get_machine_type",
    "ensure_runtime",
    "install_qemu",
    # Accelerator
    "get_accelerator",
    "detect_accelerator",
    "AcceleratorStatus",
    # Platform
    "get_platform_config",
    "PlatformConfig",
    # Types
    "ImageConfig",
    "Key",
    "Accelerator",
    "Architecture",
    "MachineType",
    "NetworkController",
    "NetworkPolicy",
    "NetworkRule",
    "EgressRule",
    "IngressRule",
    "IngressBinding",
    "NetworkEvent",
    "RuleAction",
    "NetworkProtocol",
    "OS",
    # Install API
    "install",
    # Ubuntu extras (available with quicksand[ubuntu])
    "UbuntuSandbox",
    # Alpine extras (available with quicksand[alpine])
    "AlpineSandbox",
    # Alpine Desktop extras (available with quicksand[alpine-desktop])
    "AlpineDesktopSandbox",
    # Ubuntu Desktop extras (available with quicksand[ubuntu-desktop])
    "UbuntuDesktopSandbox",
]

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand")
except Exception:
    __version__ = "0.0.0"
