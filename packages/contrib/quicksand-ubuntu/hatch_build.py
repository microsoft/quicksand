"""Hatch build hook for platform-specific Ubuntu VM image wheels."""

from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

logger = logging.getLogger(__name__)


def _read_distro_version(root: Path) -> str:
    """Read DISTRO_VERSION from __init__.py without importing the module."""
    init_file = root / "quicksand_ubuntu" / "__init__.py"
    content = init_file.read_text()
    match = re.search(r'^DISTRO_VERSION\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find DISTRO_VERSION in {init_file}")
    return match.group(1)


class UbuntuImageBuildHook(BuildHookInterface):
    """Build hook that packages Ubuntu VM images with platform-specific wheel tags."""

    PLUGIN_NAME = "ubuntu-image"

    def initialize(self, version: str, build_data: dict) -> None:
        """Verify the image exists (building if needed) and set platform-specific wheel tags."""
        from quicksand_image_tools.build_utils import (
            get_image_arch,
            set_platform_wheel_tag,
            stage_wheel_image,
        )

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return
        arch = get_image_arch()

        # Check if image exists
        distro_version = _read_distro_version(Path(self.root))

        pkg_dir = Path(self.root) / "quicksand_ubuntu"
        images_dir = pkg_dir / "images"
        image_path = images_dir / f"ubuntu-{distro_version}-{arch}.qcow2"
        manifest_path = images_dir / f"manifest-{arch}.json"
        dockerfile_path = pkg_dir / "docker" / "Dockerfile"

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {image_path.name}")
        try:
            self._snapshot_dir = stage_wheel_image(
                build_data,
                pkg_under="quicksand_ubuntu",
                dockerfile=dockerfile_path,
                image_path=image_path,
                manifest_path=manifest_path,
                platform=f"linux/{arch}",
                log=logging.getLogger("quicksand-ubuntu"),
            )
        except Exception as e:
            raise RuntimeError(
                f"Failed to build image: {e}\n\nMake sure Docker is running and accessible."
            ) from e
        self.app.display_info(f"Including image: {image_path}")

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        snap = getattr(self, "_snapshot_dir", None)
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)
            self._snapshot_dir = None
