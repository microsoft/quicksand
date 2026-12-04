"""
Quicksand Core provides the VM sandbox implementation that powers the quicksand
agent harness. Includes save/load, file sharing, and cross-platform support.

For the user-facing package, use `quicksand` instead.
"""

import logging

# Re-export _types as types for external use (internal code uses _types to avoid shadowing stdlib)
from . import _types as types
from ._types import (
    BaseImageInfo,
    BootTiming,
    EgressRule,
    Forward,
    Guest,
    Host,
    ImageConfig,
    ImageProvider,
    IngressBinding,
    IngressRule,
    Key,
    Mount,
    MountHandle,
    MountType,
    NetworkEvent,
    NetworkPolicy,
    NetworkProtocol,
    NetworkRule,
    PortForward,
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
from .qemu.image_resolver import resolve_packaged_image
from .qemu.installer import ensure_runtime, install_qemu
from .qemu.oci import OciImageRef, is_oci_ref, parse_oci_ref, pull_oci_image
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
from .qemu.qsi import inspect_qsi, is_qsi_path, pack_qsi, unpack_qsi
from .sandbox import (
    ExecuteResult,
    NetworkController,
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
    "Mount",
    "MountHandle",
    "MountType",
    "Forward",
    "Host",
    "Guest",
    "PortForward",
    "ExecuteResult",
    "SandboxUser",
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
    "BaseImageInfo",
    "ImageConfig",
    "ImageProvider",
    "ResolvedImage",
    "resolve_packaged_image",
    "MachineType",
    "Key",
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
]

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-core")
except Exception:
    __version__ = "0.0.0"

logging.getLogger("quicksand").addHandler(logging.NullHandler())
