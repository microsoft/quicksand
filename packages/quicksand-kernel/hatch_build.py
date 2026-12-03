"""Hatch build hook for platform-specific quicksand-kernel wheels.

Builds ``vmlinuz`` plus an initramfs (init, guest agent, kernel modules) and
GPL-2.0 license files in Docker if they are missing, stale, or forced via
``QUICKSAND_REBUILD_IMAGES=1``, then tags the wheel for the host platform.
The artifacts are cross-platform data; the platform tag only selects the
guest architecture.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

logger = logging.getLogger(__name__)

ARTIFACT_SUFFIXES = (".kernel", ".initrd", ".version")
LICENSE_FILES = ("COPYING", "SOURCES.md")


def _read_alpine_version(root: Path) -> str:
    """Read ALPINE_VERSION from __init__.py without importing the module."""
    init_file = root / "quicksand_kernel" / "__init__.py"
    content = init_file.read_text()
    match = re.search(r'^ALPINE_VERSION\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find ALPINE_VERSION in {init_file}")
    return match.group(1)


def _compute_build_hash(docker_dir: Path, alpine_version: str) -> str:
    """Hash all build inputs (Dockerfile, assemble script, Alpine version, Rust agent)."""
    from quicksand_image_tools.build import _agent_source_hash

    h = hashlib.sha256()
    h.update(alpine_version.encode())
    for name in ("Dockerfile", "assemble_initramfs.py"):
        p = docker_dir / name
        if p.is_file():
            h.update(name.encode())
            h.update(p.read_bytes())
    h.update(_agent_source_hash().encode())
    return h.hexdigest()[:16]


def build_kernel(
    docker_dir: Path,
    images_dir: Path,
    arch: str,
    *,
    alpine_version: str,
    licenses_dir: Path | None = None,
    force: bool = False,
    log: logging.Logger | None = None,
) -> Path:
    """Build the kernel, initramfs, and GPL-2.0 licenses for *arch*.

    Runs ``docker build`` on ``docker_dir`` with the guest agent source copied
    into its context, exporting the ``scratch`` stage. Returns the path to the
    ``.kernel`` file; the ``.initrd``, ``.version``, and ``.buildhash`` files
    sit beside it, and ``COPYING`` / ``SOURCES.md`` land in *licenses_dir*
    (defaulting to ``images_dir.parent / "licenses"``).

    Raises:
        RuntimeError: If Docker is unavailable or the build fails.
    """
    log = log or logger
    force = force or os.environ.get("QUICKSAND_REBUILD_IMAGES", "").strip() == "1"
    if not shutil.which("docker"):
        raise RuntimeError(
            "Docker is required to build quicksand-kernel. "
            "Install Docker from https://docs.docker.com/get-docker/"
        )
    from quicksand_image_tools import get_agent_source_dir

    platform = {"arm64": "linux/arm64", "amd64": "linux/amd64"}[arch]
    licenses_target = licenses_dir or (images_dir.parent / "licenses")

    # Stage the build context in a private temp dir per invocation so concurrent
    # kernel builds from the same checkout never delete each other's inputs.
    with (
        tempfile.TemporaryDirectory(prefix="quicksand-kernel-ctx-") as ctx_tmp,
        tempfile.TemporaryDirectory(prefix="quicksand-kernel-") as tmp,
    ):
        ctx_dir = Path(ctx_tmp)
        for item in docker_dir.iterdir():
            if item.name == "agent":
                continue
            dest = ctx_dir / item.name
            if item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)
        shutil.copytree(
            get_agent_source_dir(),
            ctx_dir / "agent",
            ignore=shutil.ignore_patterns("target", ".git"),
        )

        cmd = ["docker", "build"]
        if force:
            cmd.extend(["--pull", "--no-cache"])
        cmd.extend(
            [
                "--platform",
                platform,
                "--build-arg",
                f"ALPINE_VERSION={alpine_version}",
                "--build-arg",
                f"IMAGE_ARCH={arch}",
                "-o",
                tmp,
                str(ctx_dir),
            ]
        )
        log.info("Building quicksand-kernel for %s ...", arch)
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert process.stdout is not None
        for line in process.stdout:
            log.info("%s", line.rstrip())
        if process.wait() != 0:
            raise RuntimeError("Docker build of quicksand-kernel failed")

        tmp_path = Path(tmp)
        images_dir.mkdir(parents=True, exist_ok=True)
        produced = [p for p in tmp_path.iterdir() if p.is_file() and p.suffix in ARTIFACT_SUFFIXES]
        if not produced:
            raise RuntimeError(f"Docker build produced no kernel artifacts in {tmp}")
        for src in produced:
            shutil.copy(src, images_dir / src.name)

        exported_licenses = tmp_path / "licenses"
        if exported_licenses.is_dir():
            licenses_target.mkdir(parents=True, exist_ok=True)
            for src in exported_licenses.iterdir():
                if src.is_file():
                    shutil.copy(src, licenses_target / src.name)

    kernel = images_dir / f"quicksand-{arch}.kernel"
    if not kernel.exists():
        raise RuntimeError(f"Build finished but {kernel} is missing")

    try:
        build_hash = _compute_build_hash(docker_dir, alpine_version)
        (images_dir / f"quicksand-{arch}.buildhash").write_text(build_hash + "\n")
    except Exception:
        logger.debug("Could not write kernel buildhash sidecar", exc_info=True)
    return kernel


class KernelBuildHook(BuildHookInterface):
    """Build hook that packages the kernel and initramfs with platform wheel tags."""

    PLUGIN_NAME = "quicksand-kernel"

    def initialize(self, version: str, build_data: dict) -> None:
        """Verify artifacts are present and fresh (rebuilding if needed), then set wheel tag."""
        from quicksand_image_tools.build_utils import get_image_arch, set_platform_wheel_tag

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return
        arch = get_image_arch()

        root = Path(self.root)
        pkg_dir = root / "quicksand_kernel"
        images_dir = pkg_dir / "images"
        licenses_dir = pkg_dir / "licenses"
        docker_dir = pkg_dir / "docker"
        alpine_version = _read_alpine_version(root)

        kernel = images_dir / f"quicksand-{arch}.kernel"
        initrd = images_dir / f"quicksand-{arch}.initrd"
        hash_sidecar = images_dir / f"quicksand-{arch}.buildhash"

        force = os.environ.get("QUICKSAND_REBUILD_IMAGES", "").strip() == "1"
        expected_hash = _compute_build_hash(docker_dir, alpine_version)
        cached_hash = hash_sidecar.read_text().strip() if hash_sidecar.exists() else None
        has_licenses = all((licenses_dir / name).is_file() for name in LICENSE_FILES)

        missing = not (kernel.exists() and initrd.exists() and has_licenses)
        stale = cached_hash != expected_hash

        if force or missing or stale:
            reason = "forced" if force else ("missing" if missing else "inputs changed")
            self.app.display_info(f"Building kernel ({reason}): {kernel.name}...")
            self._build(
                docker_dir,
                images_dir,
                arch,
                alpine_version,
                licenses_dir=licenses_dir,
                force=force,
            )

        self.app.display_info(f"Including kernel: {kernel}")

    def _build(
        self,
        docker_dir: Path,
        images_dir: Path,
        arch: str,
        alpine_version: str,
        *,
        licenses_dir: Path | None = None,
        force: bool = False,
    ) -> None:
        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        try:
            build_kernel(
                docker_dir,
                images_dir,
                arch,
                alpine_version=alpine_version,
                licenses_dir=licenses_dir,
                force=force,
                log=logging.getLogger("quicksand-kernel"),
            )
        except ImportError as e:
            raise RuntimeError(
                f"quicksand-image-tools is required to build the kernel but failed to import: {e}"
            ) from e
        except Exception as e:
            raise RuntimeError(
                f"Failed to build kernel: {e}\n\nMake sure Docker is running and accessible."
            ) from e
