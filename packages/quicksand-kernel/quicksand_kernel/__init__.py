"""
quicksand-kernel bundles a Linux kernel and an initramfs that boot any
container filesystem as a quicksand guest.

The initramfs carries quicksand's own init, the guest agent, and the kernel
modules quicksand needs (virtio, ext4, 9p, cifs). Because all of that lives
outside the root disk, the root filesystem can be an unmodified export of any
Docker image, including distroless and scratch images. The kernel is Alpine's
``linux-virt`` build.

Usage:
    from quicksand_kernel import get_kernel

    k = get_kernel()           # host architecture
    k = get_kernel("amd64")    # explicit guest architecture
    print(k.kernel, k.initrd, k.version)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-kernel")
except Exception:
    __version__ = "0.0.0"

# Alpine release whose linux-virt package supplies the kernel and modules.
ALPINE_VERSION = "3.23"

_PACKAGE_DIR = Path(__file__).parent
_IMAGES_DIR = _PACKAGE_DIR / "images"

SUPPORTED_ARCHES = ("arm64", "amd64")


@dataclass(frozen=True)
class KernelArtifacts:
    """Paths to a built kernel and initramfs for one guest architecture.

    ``version`` is the Linux release string, for example ``6.18.55-0-virt``.
    """

    kernel: Path
    initrd: Path
    version: str
    arch: str


def get_kernel(arch: str | None = None) -> KernelArtifacts:
    """Return the bundled kernel and initramfs for *arch*.

    Args:
        arch: Guest architecture (``"arm64"`` or ``"amd64"``, aliases accepted).
            Defaults to the host architecture.

    Raises:
        FileNotFoundError: If the artifacts for *arch* are not installed.
        ValueError: If *arch* is not a recognized architecture.
    """
    from quicksand_core.host.arch import Architecture, _detect_architecture

    host_arch = _detect_architecture().image_arch
    image_arch = Architecture.from_str(arch).image_arch if arch else host_arch

    kernel = _IMAGES_DIR / f"quicksand-{image_arch}.kernel"
    initrd = _IMAGES_DIR / f"quicksand-{image_arch}.initrd"
    version_file = _IMAGES_DIR / f"quicksand-{image_arch}.version"

    if not (kernel.exists() and initrd.exists()):
        available = (
            sorted(p.name for p in _IMAGES_DIR.glob("*.kernel")) if _IMAGES_DIR.exists() else []
        )
        # Only auto-install when the package is a stub (no kernel artifacts yet)
        # and the requested architecture matches the host wheel pip would fetch.
        if not available and image_arch == host_arch:
            from quicksand_core._auto_install import auto_install_images

            auto_install_images("quicksand-kernel", _IMAGES_DIR)

    if not (kernel.exists() and initrd.exists()):
        available = (
            sorted(p.name for p in _IMAGES_DIR.glob("*.kernel")) if _IMAGES_DIR.exists() else []
        )
        if available:
            raise FileNotFoundError(
                f"quicksand-kernel for {image_arch} not found. Available: {', '.join(available)}\n"
                "Reinstall with:  quicksand install kernel"
            )
        raise FileNotFoundError(
            "No quicksand-kernel artifacts found. If you installed from PyPI, download them with:\n"
            "  quicksand install kernel"
        )

    version = version_file.read_text().strip() if version_file.exists() else "unknown"
    return KernelArtifacts(kernel=kernel, initrd=initrd, version=version, arch=image_arch)


__all__ = [
    "ALPINE_VERSION",
    "SUPPORTED_ARCHES",
    "KernelArtifacts",
    "__version__",
    "get_kernel",
]
