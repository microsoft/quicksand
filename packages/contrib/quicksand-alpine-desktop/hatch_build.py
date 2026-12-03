"""Hatch build hook for platform-specific Alpine Desktop VM image wheels."""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class AlpineDesktopImageBuildHook(BuildHookInterface):
    """Build hook that packages the pristine Alpine Desktop rootfs image."""

    PLUGIN_NAME = "alpine-desktop-image"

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
        pkg_dir = Path(self.root) / "quicksand_alpine_desktop"
        images_dir = pkg_dir / "images"
        image_path = images_dir / f"alpine-desktop-{arch}.qcow2"
        manifest_path = images_dir / f"manifest-{arch}.json"
        dockerfile_path = pkg_dir / "docker" / "Dockerfile"

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {image_path.name}")
        self._snapshot_dir = stage_wheel_image(
            build_data,
            pkg_under="quicksand_alpine_desktop",
            dockerfile=dockerfile_path,
            image_path=image_path,
            manifest_path=manifest_path,
            min_fs_size_mb=5 * 1024,
            platform=f"linux/{arch}",
            extra_context_files=chromium_ca_distrust_files(),
            log=logging.getLogger("alpine-desktop"),
        )
        self.app.display_info(f"Including image: {image_path}")

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        snap = getattr(self, "_snapshot_dir", None)
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)
            self._snapshot_dir = None
