"""Hatch build hook for platform-specific quicksand-cua VM image wheels."""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CuaImageBuildHook(BuildHookInterface):
    """Build hook that packages the pristine quicksand-cua rootfs image."""

    PLUGIN_NAME = "quicksand-cua-image"

    def initialize(self, version: str, build_data: dict) -> None:
        from quicksand_image_tools.browser_trust import chromium_ca_distrust_files
        from quicksand_image_tools.build_utils import (
            get_image_arch,
            set_platform_wheel_tag,
            stage_wheel_image,
        )

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return

        arch = get_image_arch()
        pkg_dir = Path(self.root) / "quicksand_cua"
        images_dir = pkg_dir / "images"
        image_path = images_dir / f"quicksand-cua-{arch}.qcow2"
        manifest_path = images_dir / f"manifest-{arch}.json"
        dockerfile_path = pkg_dir / "docker" / "Dockerfile"

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {image_path.name}")
        self._snapshot_dir = stage_wheel_image(
            build_data,
            pkg_under="quicksand_cua",
            dockerfile=dockerfile_path,
            image_path=image_path,
            manifest_path=manifest_path,
            platform=f"linux/{arch}",
            extra_context_files=chromium_ca_distrust_files(),
            forward_python_indexes=True,
            min_fs_size_mb=10 * 1024,
            log=logging.getLogger("quicksand-cua"),
        )
        self.app.display_info(f"Including image: {image_path}")

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        snap = getattr(self, "_snapshot_dir", None)
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)
            self._snapshot_dir = None
