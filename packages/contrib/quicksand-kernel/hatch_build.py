"""Hatch build hook for platform-specific quicksand-kernel wheels.

Builds ``vmlinuz`` plus an initramfs (init, guest agent, kernel modules) in
Docker if they are not already present, then tags the wheel for the host
platform. The artifacts are cross-platform data; the platform tag only selects
the guest architecture.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

logger = logging.getLogger(__name__)

ARTIFACT_SUFFIXES = (".kernel", ".initrd", ".version")


def _read_alpine_version(root: Path) -> str:
    """Read ALPINE_VERSION from __init__.py without importing the module."""
    init_file = root / "quicksand_kernel" / "__init__.py"
    content = init_file.read_text()
    match = re.search(r'^ALPINE_VERSION\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find ALPINE_VERSION in {init_file}")
    return match.group(1)


def build_kernel(
    docker_dir: Path,
    images_dir: Path,
    arch: str,
    *,
    alpine_version: str,
    log: logging.Logger | None = None,
) -> Path:
    """Build the kernel and initramfs for *arch* into *images_dir*.

    Runs ``docker build`` on ``docker_dir`` with the guest agent source copied
    into its context, exporting the ``scratch`` stage. Returns the path to the
    ``.kernel`` file; the ``.initrd`` and ``.version`` files sit beside it.

    Raises:
        RuntimeError: If Docker is unavailable or the build fails.
    """
    log = log or logger
    if not shutil.which("docker"):
        raise RuntimeError(
            "Docker is required to build quicksand-kernel. "
            "Install Docker from https://docs.docker.com/get-docker/"
        )
    from quicksand_image_tools import get_agent_source_dir

    platform = {"arm64": "linux/arm64", "amd64": "linux/amd64"}[arch]

    agent_dest = docker_dir / "agent"
    if agent_dest.exists():
        shutil.rmtree(agent_dest)
    shutil.copytree(
        get_agent_source_dir(), agent_dest, ignore=shutil.ignore_patterns("target", ".git")
    )

    try:
        with tempfile.TemporaryDirectory(prefix="quicksand-kernel-") as tmp:
            cmd = [
                "docker",
                "build",
                "--platform",
                platform,
                "--build-arg",
                f"ALPINE_VERSION={alpine_version}",
                "--build-arg",
                f"IMAGE_ARCH={arch}",
                "-o",
                tmp,
                str(docker_dir),
            ]
            log.info("Building quicksand-kernel for %s ...", arch)
            process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            assert process.stdout is not None
            for line in process.stdout:
                log.info("%s", line.rstrip())
            if process.wait() != 0:
                raise RuntimeError("Docker build of quicksand-kernel failed")

            images_dir.mkdir(parents=True, exist_ok=True)
            produced = [p for p in Path(tmp).iterdir() if p.suffix in ARTIFACT_SUFFIXES]
            if not produced:
                raise RuntimeError(f"Docker build produced no kernel artifacts in {tmp}")
            for src in produced:
                shutil.copy(src, images_dir / src.name)
    finally:
        shutil.rmtree(agent_dest, ignore_errors=True)

    kernel = images_dir / f"quicksand-{arch}.kernel"
    if not kernel.exists():
        raise RuntimeError(f"Build finished but {kernel} is missing")
    return kernel


class KernelBuildHook(BuildHookInterface):
    """Build hook that packages the kernel and initramfs with platform wheel tags."""

    PLUGIN_NAME = "quicksand-kernel"

    def initialize(self, version: str, build_data: dict) -> None:
        """Verify the artifacts exist (building if needed) and set the wheel tag."""
        from quicksand_image_tools.build_utils import get_image_arch, set_platform_wheel_tag

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return
        arch = get_image_arch()

        root = Path(self.root)
        images_dir = root / "quicksand_kernel" / "images"
        docker_dir = root / "quicksand_kernel" / "docker"
        kernel = images_dir / f"quicksand-{arch}.kernel"
        initrd = images_dir / f"quicksand-{arch}.initrd"

        if not (kernel.exists() and initrd.exists()):
            self.app.display_info(f"Kernel not found: {kernel.name}, building...")
            self._build(docker_dir, images_dir, arch, _read_alpine_version(root))

        self.app.display_info(f"Including kernel: {kernel}")

    def _build(self, docker_dir: Path, images_dir: Path, arch: str, alpine_version: str) -> None:
        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        try:
            build_kernel(
                docker_dir,
                images_dir,
                arch,
                alpine_version=alpine_version,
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
