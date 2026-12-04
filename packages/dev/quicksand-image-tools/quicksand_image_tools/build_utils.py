"""Build-time utilities for quicksand image package hooks.

Centralizes architecture detection and platform wheel tagging that was
previously duplicated across every ``hatch_build.py`` in the monorepo.
"""

from __future__ import annotations

import logging
import os
import sysconfig
from pathlib import Path

_X86_NAMES = {"x86_64", "amd64", "x64"}
_ARM_NAMES = {"arm64", "aarch64"}


def get_image_arch() -> str:
    """Return the image architecture string for the host (``"amd64"`` or ``"arm64"``).

    On Windows, detects the native hardware architecture to see through
    x86_64-on-ARM64 transparent emulation.
    """
    from quicksand_core.host.arch import _detect_architecture

    return _detect_architecture().image_arch


def set_platform_wheel_tag(
    build_data: dict,
    *,
    target_name: str = "wheel",
    version: str = "",
) -> bool:
    """Mark the wheel as platform-specific and set the ``py3-none-<platform>`` tag.

    On Windows ARM64, ``sysconfig.get_platform()`` returns ``win-amd64`` when
    Python runs under x86_64 emulation.  We override the tag to ``win_arm64``
    based on native hardware detection so the wheel is correctly tagged.

    Returns ``True`` if the build should proceed (real wheel build) or ``False``
    if it should be skipped (editable install or non-wheel target).

    Raises:
        RuntimeError: If the host architecture is unsupported (only for real builds).
    """
    if target_name != "wheel" or version == "editable":
        return False
    if os.environ.get("QUICKSAND_PURE_WHEEL", "").strip() == "1":
        build_data["pure_python"] = True
        return False
    native_arch = get_image_arch()  # validates arch, raises on unsupported
    build_data["pure_python"] = False
    platform_tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")

    # Override tag on Windows ARM64 with emulated x64 Python
    if native_arch == "arm64" and "win_amd64" in platform_tag:
        platform_tag = "win_arm64"

    # PyPI requires manylinux tags for Linux wheels (PEP 600)
    if platform_tag.startswith("linux_"):
        platform_tag = platform_tag.replace("linux_", "manylinux_2_17_", 1)

    build_data["tag"] = f"py3-none-{platform_tag}"
    return True


def stage_wheel_image(
    build_data: dict,
    *,
    pkg_under: str,
    dockerfile: Path,
    image_path: Path,
    manifest_path: Path,
    platform: str,
    log: logging.Logger,
    arch: str | None = None,
    project_root: Path | None = None,
    extra_context_files: dict[str, bytes] | None = None,
    forward_python_indexes: bool = False,
    min_fs_size_mb: int | None = None,
) -> Path:
    """Build *image_path* + *manifest_path* and capture an isolated snapshot for Hatch.

    Captures the disk/manifest pair into a per-invocation snapshot directory
    while ``build_image()`` still holds its output lock, so overlapping wheel
    builds for the same architecture cannot archive a disk from one build with
    a manifest from another. Returns the snapshot directory so the caller's
    ``finalize()`` hook can remove it (an ``atexit`` handler also cleans it up).
    """
    import atexit
    import shutil
    import uuid

    from quicksand_image_tools.build import DEFAULT_CACHE_DIR, build_image

    image_path.parent.mkdir(parents=True, exist_ok=True)
    snap_root = DEFAULT_CACHE_DIR.parent / "wheel-snapshots"
    snap_root.mkdir(parents=True, exist_ok=True)
    try:
        if snap_root.stat().st_dev != image_path.parent.stat().st_dev:
            # Prefer a same-filesystem root outside the package directory so os.link stays O(1).
            fallback_base = (
                project_root if project_root is not None else image_path.parents[3 if arch else 2]
            )
            snap_root = fallback_base / ".quicksand-wheel-snapshots"
            snap_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        log.debug("Could not inspect snapshot filesystem; using default snapshot dir", exc_info=exc)
    snap_dir = snap_root / f"{pkg_under}-{uuid.uuid4().hex[:8]}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    atexit.register(shutil.rmtree, snap_dir, ignore_errors=True)
    try:
        build_image(
            dockerfile,
            output_path=image_path,
            manifest_path=manifest_path,
            platform=platform,
            extra_context_files=extra_context_files,
            forward_python_indexes=forward_python_indexes,
            min_fs_size_mb=min_fs_size_mb,
            snapshot_dir=snap_dir,
            log=log,
        )
    except BaseException:
        shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    snap_image = snap_dir / image_path.name
    snap_manifest = snap_dir / manifest_path.name
    wheel_images_dir = f"{pkg_under}/images/{arch}" if arch else f"{pkg_under}/images"
    force_include = build_data.setdefault("force_include", {})
    force_include[str(snap_image)] = f"{wheel_images_dir}/{image_path.name}"
    force_include[str(snap_manifest)] = f"{wheel_images_dir}/manifest.json"
    return snap_dir
