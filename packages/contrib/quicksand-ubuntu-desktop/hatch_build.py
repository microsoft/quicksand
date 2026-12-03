"""Hatch build hook for platform-specific Ubuntu Desktop VM image wheels."""

from __future__ import annotations

import logging
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class UbuntuDesktopImageBuildHook(BuildHookInterface):
    """Build hook that packages the pristine Ubuntu Desktop rootfs image."""

    PLUGIN_NAME = "ubuntu-desktop-image"

    def initialize(self, version: str, build_data: dict) -> None:
        from quicksand_image_tools import build_image
        from quicksand_image_tools.browser_trust import firefox_ca_distrust_files
        from quicksand_image_tools.build_utils import get_image_arch, set_platform_wheel_tag

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return

        arch = get_image_arch()
        pkg_dir = Path(self.root) / "quicksand_ubuntu_desktop"
        images_dir = pkg_dir / "images"
        image_path = images_dir / f"ubuntu-desktop-{arch}.qcow2"
        manifest_path = images_dir / f"manifest-{arch}.json"
        dockerfile_path = pkg_dir / "docker" / "Dockerfile"

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {image_path.name}")
        build_image(
            dockerfile_path,
            output_path=image_path,
            manifest_path=manifest_path,
            min_fs_size_mb=5 * 1024,
            platform=f"linux/{arch}",
            extra_context_files=firefox_ca_distrust_files(),
            log=logging.getLogger("ubuntu-desktop"),
        )
        force_include = build_data.setdefault("force_include", {})
        force_include[str(image_path)] = f"quicksand_ubuntu_desktop/images/{image_path.name}"
        force_include[str(manifest_path)] = "quicksand_ubuntu_desktop/images/manifest.json"
        self.app.display_info(f"Including image: {image_path}")
