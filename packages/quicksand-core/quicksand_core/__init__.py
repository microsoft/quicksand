"""
Quicksand Core provides the VM sandbox implementation that powers the quicksand
agent harness. Includes save/load, file sharing, and cross-platform support.

For the user-facing package, install ``quick-sandbox`` and import ``quicksand``.
"""

import logging

# Re-export _types as types for external use (internal code uses _types to avoid shadowing stdlib)
from . import _types as types
from ._paths import quicksand_home
from ._types import (
    LAN,
    PUBLIC,
    BootTiming,
    Egress,
    Forward,
    ForwardBinding,
    Guest,
    Host,
    ImageConfig,
    ImageProvider,
    Ingress,
    Key,
    Mount,
    MountHandle,
    MountType,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    NetworkRule,
    NetworkTarget,
    PullPolicy,
    QuicksandGuestAgentMethod,
    ResolvedImage,
    RuleAction,
    SaveManifest,
)
from .host import (
    OS,
    Accelerator,
    AcceleratorStatus,
    Architecture,
    BaseOSConfig,
    DarwinConfig,
    LinuxConfig,
    OSConfig,
    WindowsConfig,
)
from .qemu.arch import (
    ArchitectureConfig,
    ARM64Config,
    BaseArchitectureConfig,
    MachineType,
    X86_64Config,
)
from .qemu.image_resolver import PackagedImageProvider, resolve_packaged_image
from .qemu.installer import ensure_runtime, install_qemu
from .qemu.oci import (
    OciImageNotFoundError,
    OciImageRef,
    ghcr_image_ref,
    is_oci_ref,
    parse_oci_ref,
    pull_oci_image,
)
from .qemu.platform import (
    PlatformConfig,
    RuntimeInfo,
    detect_accelerator,
    get_accelerator,
    get_machine_type,
    get_platform_config,
    get_runtime,
    is_runtime_available,
)
from .qemu.pypi import PypiImageRef, is_pypi_ref, parse_pypi_ref, pull_pypi_image
from .sandbox import (
    EgressController,
    ExecuteResult,
    IngressController,
    MountController,
    NetworkController,
    PortForwardsController,
    Sandbox,
    SandboxConfig,
    SandboxConfigParams,
    SandboxUser,
)

__all__ = [  # noqa: RUF022
    # Types module alias
    "types",
    # Core
    "Sandbox",
    "SandboxConfig",
    "SandboxConfigParams",
    "PullPolicy",
    "Mount",
    "MountHandle",
    "MountType",
    "Forward",
    "Host",
    "Guest",
    "ExecuteResult",
    "SandboxUser",
    # Boot timing
    "BootTiming",
    # Save
    "SaveManifest",
    # Paths
    "quicksand_home",
    # Dockerless OCI images
    "OciImageNotFoundError",
    "OciImageRef",
    "ghcr_image_ref",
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
    "PlatformConfig",
    "get_platform_config",
    # Architecture configs
    "ArchitectureConfig",
    "BaseArchitectureConfig",
    "X86_64Config",
    "ARM64Config",
    # OS configs
    "OSConfig",
    "BaseOSConfig",
    "LinuxConfig",
    "DarwinConfig",
    "WindowsConfig",
    # Types
    "Accelerator",
    "QuicksandGuestAgentMethod",
    "Architecture",
    "ImageConfig",
    "ImageProvider",
    "PackagedImageProvider",
    "ResolvedImage",
    "resolve_packaged_image",
    "MachineType",
    "Key",
    "MountController",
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
]

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-core")
except Exception:
    __version__ = "0.0.0"

logging.getLogger("quicksand").addHandler(logging.NullHandler())
