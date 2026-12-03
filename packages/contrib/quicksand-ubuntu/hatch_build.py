"""Hatch build hook for platform-specific Ubuntu VM image wheels."""

from __future__ import annotations

import logging
import re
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
        from quicksand_image_tools.build_utils import get_image_arch, set_platform_wheel_tag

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

        self.app.display_info(f"Ensuring image is up to date: {image_path.name}")
        self._build_image(dockerfile_path, image_path, manifest_path, platform=f"linux/{arch}")

        force_include = build_data.setdefault("force_include", {})
        force_include[str(image_path)] = f"quicksand_ubuntu/images/{image_path.name}"
        force_include[str(manifest_path)] = "quicksand_ubuntu/images/manifest.json"
        self.app.display_info(f"Including image: {image_path}")

    def _build_image(
        self,
        dockerfile: Path,
        output: Path,
        manifest_path: Path,
        *,
        platform: str | None = None,
    ) -> None:
        """Build the pristine rootfs VM image using quicksand-image-tools."""
        try:
            from quicksand_image_tools import build_image

            logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
            build_log = logging.getLogger("quicksand-ubuntu")

            output.parent.mkdir(parents=True, exist_ok=True)
            build_image(
                dockerfile,
                output_path=output,
                manifest_path=manifest_path,
                platform=platform,
                log=build_log,
            )

        except ImportError as e:
            raise RuntimeError(
                f"quicksand-image-tools is required to build images but failed to import: {e}\n\n"
                f"This should be installed automatically as a build dependency.\n"
                f"If building manually, install it first:\n"
                f"  pip install quicksand-image-tools"
            ) from e
        except Exception as e:
            raise RuntimeError(
                f"Failed to build image: {e}\n\nMake sure Docker is running and accessible."
            ) from e
