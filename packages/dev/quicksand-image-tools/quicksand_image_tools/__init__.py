"""
Quicksand Image Tools: Build custom VM images from Dockerfiles.

This package provides tools for building custom quicksand VM images.

Quick start:
    from quicksand_image_tools import build_image

    # Build from a Dockerfile
    image_path = build_image("./Dockerfile")

The Rust guest agent and initramfs init source are included in this package at
quicksand-guest-agent/ and built into the shared quicksand-kernel initramfs.
"""

from .build import build_image, get_agent_source_dir
from .from_docker import build_image_from_docker
from .scaffold import scaffold

__all__ = ["build_image", "build_image_from_docker", "get_agent_source_dir", "scaffold"]

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("quicksand-image-tools")
except Exception:
    __version__ = "0.0.0"
