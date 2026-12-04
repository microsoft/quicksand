"""Hatchling build hook plugin for quicksand pristine VM image packages.

Registered under the ``hatch`` entry-point group as ``quicksand-image`` so
image packages only need declarative configuration in ``pyproject.toml``::

    [tool.hatch.build.hooks.quicksand-image]
    min-fs-size-mb = 10240
    forward-python-indexes = true
    browser-ca-distrust = "chromium"

For sdist builds the hook excludes built image artifacts while keeping
``docker/`` so users can still build from source. For wheel builds it excludes
``docker/`` and any stale files under ``images/``, tags the wheel for the
target platform (unless ``QUICKSAND_PURE_WHEEL=1``), and stages an isolated
``images/{arch}/image.qcow2`` + ``images/{arch}/manifest.json`` snapshot via
``force_include``.
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface
from hatchling.plugin import hookimpl

_BROWSER_CA_DISTRUST_VALUES = {"chromium", "firefox"}
_PYPI_WHEEL_SIZE_LIMIT_BYTES = 100 * 1024 * 1024  # 100 MiB PyPI default file limit


def _append_excludes(build_config: Any, patterns: list[str]) -> None:
    """Add *patterns* to the target's Hatch ``exclude`` list and refresh its cache."""
    target_config = build_config.target_config
    if "exclude" in target_config:
        existing = target_config["exclude"]
    elif "exclude" in build_config.build_config:
        existing = build_config.build_config["exclude"]
    else:
        existing = build_config.default_exclude()
    merged = list(existing)
    for pattern in patterns:
        if pattern not in merged:
            merged.append(pattern)
    target_config["exclude"] = merged
    build_config.__dict__.pop("exclude_spec", None)


class QuicksandImageBuildHook(BuildHookInterface):
    """Build hook that packages a pristine VM rootfs image into platform wheels."""

    PLUGIN_NAME = "quicksand-image"

    def _package_name(self) -> str:
        raw = self.config.get("package")
        if raw is not None:
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError("quicksand-image hook 'package' option must be a non-empty string")
            return raw.strip()
        return self.metadata.name.replace("-", "_")

    def _extra_context_files(self) -> dict[str, bytes] | None:
        browser = self.config.get("browser-ca-distrust")
        if browser is None:
            return None
        if not isinstance(browser, str) or browser not in _BROWSER_CA_DISTRUST_VALUES:
            allowed = ", ".join(sorted(_BROWSER_CA_DISTRUST_VALUES))
            raise ValueError(
                f"Unsupported 'browser-ca-distrust' value {browser!r}; expected one of: {allowed}"
            )
        from quicksand_image_tools.browser_trust import (
            chromium_ca_distrust_files,
            firefox_ca_distrust_files,
        )

        if browser == "chromium":
            return chromium_ca_distrust_files()
        return firefox_ca_distrust_files()

    def _min_fs_size_mb(self) -> int | None:
        raw = self.config.get("min-fs-size-mb")
        if raw is None:
            return None
        if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
            raise ValueError("quicksand-image hook 'min-fs-size-mb' must be a positive integer")
        return raw

    def _forward_python_indexes(self) -> bool:
        raw = self.config.get("forward-python-indexes", False)
        if not isinstance(raw, bool):
            raise ValueError("quicksand-image hook 'forward-python-indexes' must be a boolean")
        return raw

    def _dockerfile_path(self, root: Path, pkg_under: str) -> Path:
        raw = self.config.get("dockerfile")
        if raw is None:
            return root / pkg_under / "docker" / "Dockerfile"
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("quicksand-image hook 'dockerfile' must be a non-empty string")
        return root / raw

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        self._snapshot_dir: Path | None = None
        pkg_under = self._package_name()

        if self.target_name == "sdist":
            _append_excludes(
                self.build_config,
                [
                    ".quicksand-wheel-snapshots",
                    f"{pkg_under}/images/*.qcow2",
                    f"{pkg_under}/images/*.buildhash",
                    f"{pkg_under}/images/*.tmp",
                    f"{pkg_under}/images/manifest*.json",
                    f"{pkg_under}/images/*/*.qcow2",
                    f"{pkg_under}/images/*/*.buildhash",
                    f"{pkg_under}/images/*/*.tmp",
                    f"{pkg_under}/images/*/manifest*.json",
                ],
            )
            return

        if self.target_name != "wheel" or version == "editable":
            return

        # Exclude docker/ and any local images/ artifacts for both fat and pure wheels;
        # fat wheels re-inject only the atomic snapshot via force_include below.
        _append_excludes(
            self.build_config,
            [
                f"{pkg_under}/docker",
                f"{pkg_under}/images",
            ],
        )

        from quicksand_image_tools.build_utils import (
            get_image_arch,
            set_platform_wheel_tag,
            stage_wheel_image,
        )

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return

        arch = get_image_arch()
        root = Path(self.root)
        images_dir = root / pkg_under / "images" / arch
        image_path = images_dir / "image.qcow2"
        manifest_path = images_dir / "manifest.json"
        dockerfile_path = self._dockerfile_path(root, pkg_under)
        extra_context_files = self._extra_context_files()
        forward_python_indexes = self._forward_python_indexes()
        min_fs_size_mb = self._min_fs_size_mb()

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {arch}/{image_path.name}")
        try:
            self._snapshot_dir = stage_wheel_image(
                build_data,
                pkg_under=pkg_under,
                dockerfile=dockerfile_path,
                image_path=image_path,
                manifest_path=manifest_path,
                platform=f"linux/{arch}",
                arch=arch,
                project_root=root,
                extra_context_files=extra_context_files,
                forward_python_indexes=forward_python_indexes,
                min_fs_size_mb=min_fs_size_mb,
                log=logging.getLogger(self.metadata.name),
            )
        except Exception as e:
            raise RuntimeError(
                f"Failed to build image for {self.metadata.name}: {e}\n\n"
                "Make sure Docker is running and accessible."
            ) from e
        self.app.display_info(f"Including image: {image_path}")

    def finalize(self, version: str, build_data: dict[str, Any], artifact_path: str) -> None:
        snap = getattr(self, "_snapshot_dir", None)
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)
            self._snapshot_dir = None

        if self.target_name != "wheel" or version == "editable":
            return

        wheel_path = Path(artifact_path)
        try:
            wheel_size = wheel_path.stat().st_size
        except OSError:
            return

        if wheel_size >= _PYPI_WHEEL_SIZE_LIMIT_BYTES:
            size_mb = wheel_size / (1024 * 1024)
            self.app.display_warning(
                f"WARNING: Built wheel {wheel_path.name} is {size_mb:.1f} MB "
                "(>= 100 MB PyPI file size limit) and cannot be published to PyPI "
                "without a quota increase. For large images, publishing to an OCI "
                "container registry (e.g. GHCR) and passing the image reference to "
                "Sandbox(image=...) is the better approach."
            )


@hookimpl
def hatch_register_build_hook() -> type[BuildHookInterface]:
    """Register the ``quicksand-image`` build hook with Hatchling."""
    return QuicksandImageBuildHook
