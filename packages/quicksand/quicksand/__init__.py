"""
Quicksand lets you boot any OCI or Docker container image in a real
hardware-isolated Linux VM on macOS, Windows, or Linux. Install directly from
PyPI. No Docker daemon and no root privileges required. Pre-built Alpine and Ubuntu
images are also available.

Quick start with any container image (pip install quick-sandbox):
    import asyncio
    from quicksand import Sandbox

    async def main():
        async with Sandbox(image="python:3.12-slim") as sb:
            result = await sb.execute("python3 --version")
            print(result.stdout)

    asyncio.run(main())

Or with a pre-built PyPI image (downloaded and cached automatically, or pre-installed):
    from quicksand import Sandbox

    async with Sandbox(image="pypi://quicksand-alpine") as sb:
        result = await sb.execute("cat /etc/os-release")

Install extras:
    pip install quick-sandbox                   # Bundled QEMU + shared kernel (boots any OCI image)
    pip install 'quick-sandbox[alpine]'         # Bundled Alpine image (~8 MB wheel, fastest boot)
    pip install 'quick-sandbox[ubuntu]'         # Bundled Ubuntu image (~48 MB wheel)
    pip install 'quick-sandbox[alpine-desktop]' # Alpine Xfce4 + Chromium desktop (GHCR-backed)
    pip install 'quick-sandbox[ubuntu-desktop]' # Ubuntu Xfce4 + Firefox desktop (GHCR)
    pip install 'quick-sandbox[agent]'          # Python 3.12 AI agent sandbox (GHCR)
    pip install 'quick-sandbox[cua]'            # Playwright + Chromium browser sandbox (GHCR)
    pip install 'quick-sandbox[dev]'            # Build custom Dockerfiles and scaffold packages
"""

# Re-export everything from quicksand-core
from quicksand_core import (
    LAN,
    OS,
    PUBLIC,
    Accelerator,
    AcceleratorStatus,
    Architecture,
    BootTiming,
    Egress,
    EgressController,
    ExecuteResult,
    Forward,
    ForwardBinding,
    Guest,
    Host,
    ImageConfig,
    Ingress,
    IngressController,
    Key,
    MachineType,
    Mount,
    MountController,
    MountHandle,
    MountType,
    NetworkController,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    NetworkRule,
    NetworkTarget,
    OciImageNotFoundError,
    OciImageRef,
    PlatformConfig,
    PortForwardsController,
    PypiImageRef,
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
    install_qemu,
    is_oci_ref,
    is_pypi_ref,
    is_runtime_available,
    parse_oci_ref,
    parse_pypi_ref,
    pull_oci_image,
    pull_pypi_image,
)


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


class _IncompatibleOptionalSandbox:
    """Placeholder raised when an outdated contrib sandbox package is installed."""

    def __init__(
        self,
        install_extra: str,
        package_name: str,
        sandbox_type: str,
        expected_prefix: str,
    ):
        self._install_extra = install_extra
        self._package_name = package_name
        self._sandbox_type = sandbox_type
        self._expected_prefix = expected_prefix

    def __call__(self, *args, **kwargs):
        raise ImportError(
            f"Installed {self._package_name} is incompatible with this version of quicksand "
            f"(older releases default to bare image names instead of "
            f"'{self._expected_prefix}...').\n"
            f"Upgrade with: pip install --upgrade 'quick-sandbox[{self._install_extra}]'"
        )

    def __repr__(self):
        return f"<{self._sandbox_type}: incompatible {self._package_name} version>"


def _has_expected_ghcr_default(module: object) -> bool:
    """Return True if *module* exports a ``DEFAULT_IMAGE`` pinned to ``ghcr.io``."""
    default_image = getattr(module, "DEFAULT_IMAGE", None)
    if not isinstance(default_image, str) or not default_image:
        return False
    try:
        return parse_oci_ref(default_image).registry == "ghcr.io"
    except ValueError:
        return False


# Conditionally import image extras if available
try:
    import quicksand_ubuntu as _quicksand_ubuntu

    if not is_pypi_ref(str(getattr(_quicksand_ubuntu, "DEFAULT_IMAGE", ""))):
        UbuntuSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "ubuntu", "quicksand-ubuntu", "UbuntuSandbox", "pypi://"
        )
    else:
        UbuntuSandbox = _quicksand_ubuntu.UbuntuSandbox
except ImportError:
    UbuntuSandbox = _MissingOptionalSandbox("ubuntu", "UbuntuSandbox")  # type: ignore[misc, assignment]

try:
    import quicksand_alpine as _quicksand_alpine

    if not is_pypi_ref(str(getattr(_quicksand_alpine, "DEFAULT_IMAGE", ""))):
        AlpineSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "alpine", "quicksand-alpine", "AlpineSandbox", "pypi://"
        )
    else:
        AlpineSandbox = _quicksand_alpine.AlpineSandbox
except ImportError:
    AlpineSandbox = _MissingOptionalSandbox("alpine", "AlpineSandbox")  # type: ignore[misc, assignment]

try:
    import quicksand_alpine_desktop as _quicksand_alpine_desktop

    if not _has_expected_ghcr_default(_quicksand_alpine_desktop):
        AlpineDesktopSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "alpine-desktop", "quicksand-alpine-desktop", "AlpineDesktopSandbox", "ghcr.io/"
        )
    else:
        AlpineDesktopSandbox = _quicksand_alpine_desktop.AlpineDesktopSandbox
except ImportError:
    AlpineDesktopSandbox = _MissingOptionalSandbox("alpine-desktop", "AlpineDesktopSandbox")  # type: ignore[misc, assignment]

try:
    import quicksand_ubuntu_desktop as _quicksand_ubuntu_desktop

    if not _has_expected_ghcr_default(_quicksand_ubuntu_desktop):
        UbuntuDesktopSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "ubuntu-desktop", "quicksand-ubuntu-desktop", "UbuntuDesktopSandbox", "ghcr.io/"
        )
    else:
        UbuntuDesktopSandbox = _quicksand_ubuntu_desktop.UbuntuDesktopSandbox
except ImportError:
    UbuntuDesktopSandbox = _MissingOptionalSandbox("ubuntu-desktop", "UbuntuDesktopSandbox")  # type: ignore[misc, assignment]

try:
    import quicksand_agent as _quicksand_agent

    if not _has_expected_ghcr_default(_quicksand_agent):
        AgentSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "agent", "quicksand-agent", "AgentSandbox", "ghcr.io/"
        )
    else:
        AgentSandbox = _quicksand_agent.AgentSandbox
except ImportError:
    AgentSandbox = _MissingOptionalSandbox("agent", "AgentSandbox")  # type: ignore[misc, assignment]

try:
    import quicksand_cua as _quicksand_cua

    if not _has_expected_ghcr_default(_quicksand_cua):
        CuaSandbox = _IncompatibleOptionalSandbox(  # type: ignore[misc, assignment]
            "cua", "quicksand-cua", "CuaSandbox", "ghcr.io/"
        )
    else:
        CuaSandbox = _quicksand_cua.CuaSandbox
except ImportError:
    CuaSandbox = _MissingOptionalSandbox("cua", "CuaSandbox")  # type: ignore[misc, assignment]

__all__ = [  # noqa: RUF022
    # Core
    "Sandbox",
    "SandboxConfig",
    "SandboxConfigParams",
    "SandboxUser",
    "Mount",
    "MountHandle",
    "MountType",
    "MountController",
    "Forward",
    "Host",
    "Guest",
    "ExecuteResult",
    # Boot timing
    "BootTiming",
    # Save
    "SaveManifest",
    # Dockerless OCI images
    "OciImageNotFoundError",
    "OciImageRef",
    "is_oci_ref",
    "parse_oci_ref",
    "pull_oci_image",
    # PyPI image wheels
    "PypiImageRef",
    "is_pypi_ref",
    "parse_pypi_ref",
    "pull_pypi_image",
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
    "EgressController",
    "IngressController",
    "PortForwardsController",
    "NetworkPolicy",
    "NetworkRule",
    "NetworkTarget",
    "PUBLIC",
    "LAN",
    "Egress",
    "Ingress",
    "ForwardBinding",
    "NetworkEvent",
    "RuleAction",
    "NetworkProtocol",
    "OS",
    # Optional sandbox extras
    "UbuntuSandbox",
    "AlpineSandbox",
    "AlpineDesktopSandbox",
    "UbuntuDesktopSandbox",
    "AgentSandbox",
    "CuaSandbox",
]

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand")
except Exception:
    __version__ = "0.0.0"
