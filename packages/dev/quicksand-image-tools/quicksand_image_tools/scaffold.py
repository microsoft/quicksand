"""Scaffolding for new pristine quicksand image packages.

Generates a minimal Python package that builds a pristine rootfs qcow2 image
from a standard Dockerfile and boots it with ``quicksand-kernel``.
"""

from __future__ import annotations

import keyword
import re
import sys
from pathlib import Path

_VALID_PACKAGE_NAME = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


def _to_under(name: str) -> str:
    return name.replace("-", "_")


def _to_title(name: str) -> str:
    parts = _to_under(name).split("_")
    title = "".join(p.capitalize() for p in parts)
    if title.endswith("Sandbox"):
        title = title[: -len("Sandbox")]
    return title


def scaffold(
    name: str,
    *,
    base_image: str = "ubuntu:24.04",
    output_dir: Path | None = None,
) -> Path:
    """Scaffold a new pristine image package.

    Args:
        name: Package name (e.g. ``quicksand-mylinux`` or ``my-sandbox``).
        base_image: Docker ``FROM`` image for the starter Dockerfile.
        output_dir: Where to create the package. Defaults to ``./<name>``.

    Returns:
        Path to the created package directory.
    """
    name = name.lower().strip()
    if not name or "/" in name or "\\" in name:
        raise ValueError("name must be a plain package name, not a path")
    base_image = base_image.strip()
    if not base_image or any(ch.isspace() for ch in base_image):
        raise ValueError(f"Invalid base image reference: {base_image!r}")
    if not _VALID_PACKAGE_NAME.match(name):
        raise ValueError(
            f"Invalid package name {name!r}: must start with a letter and contain only "
            "lowercase letters, digits, and single hyphens"
        )
    if name in {"base", "overlay"}:
        raise ValueError(
            f"Package name {name!r} is reserved (the old 'scaffold {name} <name>' syntax was "
            "removed; run 'quicksand dev scaffold <name>' directly)."
        )
    pkg_under = _to_under(name)
    if not pkg_under.isidentifier() or keyword.iskeyword(pkg_under):
        raise ValueError(f"Invalid Python package identifier derived from {name!r}: {pkg_under!r}")
    _windows_reserved = (
        {"con", "prn", "aux", "nul"}
        | {f"com{i}" for i in range(1, 10)}
        | {f"lpt{i}" for i in range(1, 10)}
    )
    if name.lower() in _windows_reserved or pkg_under.lower() in _windows_reserved:
        raise ValueError(
            f"Package name {name!r} uses a Windows-reserved device name; "
            "choose a distinct name (e.g. quicksand-<name>)."
        )
    if pkg_under in sys.stdlib_module_names:
        raise ValueError(
            f"Package name {name!r} collides with Python standard library module {pkg_under!r}; "
            "choose a distinct name (e.g. quicksand-<name>)."
        )

    dest = output_dir if output_dir is not None else Path(name)
    if dest.exists():
        if not dest.is_dir():
            raise FileExistsError(f"{dest} already exists and is not a directory")
        if any(dest.iterdir()):
            raise FileExistsError(f"{dest} already exists and is non-empty")

    title = _to_title(name)
    if not title:
        raise ValueError(
            f"Package name {name!r} produces an empty sandbox class prefix; "
            "choose a more specific package name"
        )
    image_name = name.removeprefix("quicksand-") or name
    _reserved_package_names = {
        "quick-sandbox",
        "quicksand",
        "quicksand-core",
        "quicksand-kernel",
        "quicksand-image-tools",
        "quicksand-qemu",
        "quicksand-build-tools",
        "quicksand-smb",
        "quicksand-agent",
        "quicksand-cua",
        "hatchling",
    }
    if name in _reserved_package_names:
        raise ValueError(
            f"Package name {name!r} conflicts with a reserved or dependency distribution name; "
            "choose a distinct package name"
        )
    _reserved_image_names = {
        "ubuntu",
        "alpine",
        "agent",
        "cua",
        "ubuntu-desktop",
        "alpine-desktop",
        "quicksand-agent",
        "quicksand-cua",
        "kernel",
        "qemu",
        "dev",
        "all",
    }
    if image_name in _reserved_image_names:
        raise ValueError(
            f"Image name {image_name!r} (derived from {name!r}) conflicts with a reserved or "
            "shipped quicksand image name; choose a distinct package name"
        )
    class_name = f"{title}Sandbox"

    pkg_dir = dest / pkg_under
    docker_dir = pkg_dir / "docker"
    images_dir = pkg_dir / "images"
    docker_dir.mkdir(parents=True, exist_ok=True)
    images_dir.mkdir(parents=True, exist_ok=True)

    def _compatible_range(dist_name: str, fallback: str) -> str:
        try:
            from importlib.metadata import version

            raw = version(dist_name)
        except Exception:
            return fallback
        public = raw.split("+", 1)[0]
        match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", public)
        if not match:
            return fallback
        major, minor = int(match.group(1)), int(match.group(2))
        patch = int(match.group(3)) if match.group(3) is not None else 0
        is_prerelease = bool(re.search(r"(?:\.dev|a|b|rc)\d*", public[match.end() :]))
        floor = f"{major}.{minor}.{patch}.dev0" if is_prerelease else f"{major}.{minor}.{patch}"
        upper = f"{major}.{minor + 1}.0" if major == 0 else f"{major + 1}.0.0"
        return f"{dist_name}>={floor},<{upper}"

    core_dep = _compatible_range("quicksand-core", "quicksand-core>=0.14.4,<0.15.0")
    kernel_dep = _compatible_range("quicksand-kernel", "quicksand-kernel>=0.1.0,<0.2.0")
    tools_dep = _compatible_range("quicksand-image-tools", "quicksand-image-tools>=0.7.0,<0.8.0")

    (dest / "pyproject.toml").write_text(
        f"""[project]
name = "{name}"
version = "0.1.0"
description = "Pre-built {image_name} VM image for quicksand"
readme = "README.md"
requires-python = ">=3.11"
license = "MIT"
dependencies = [
    "{core_dep}",
    "{kernel_dep}",
]

[build-system]
requires = [
    "hatchling",
    "{tools_dep}",
    "{core_dep}",
]
build-backend = "hatchling.build"

[tool.hatch.build.targets.sdist]
exclude = [
    "{pkg_under}/images/*.qcow2",
    "{pkg_under}/images/*.buildhash",
    "{pkg_under}/images/manifest*.json",
]

[tool.hatch.build.targets.wheel]
packages = ["{pkg_under}"]
exclude = [
    "{pkg_under}/docker",
    "{pkg_under}/images/*.qcow2",
    "{pkg_under}/images/*.buildhash",
    "{pkg_under}/images/manifest*.json",
]

[tool.hatch.build.targets.wheel.hooks.custom]

[project.entry-points."quicksand.images"]
{image_name} = "{pkg_under}:image"
""",
        encoding="utf-8",
    )

    (dest / "README.md").write_text(
        f"""# {name}

Pre-built `{image_name}` VM image for [quicksand](https://github.com/microsoft/quicksand).

```bash
pip install {name}
```

```python
from {pkg_under} import {class_name}

async with {class_name}() as sb:
    result = await sb.execute("cat /etc/os-release")
    print(result.stdout)
```
""",
        encoding="utf-8",
    )

    (dest / "hatch_build.py").write_text(
        f'''"""Hatch build hook for platform-specific {name} VM image wheels."""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class ImageBuildHook(BuildHookInterface):
    """Build hook that packages the pristine rootfs image with platform wheel tags."""

    PLUGIN_NAME = "{name}-image"

    def initialize(self, version: str, build_data: dict) -> None:
        from quicksand_image_tools.build_utils import (
            get_image_arch,
            set_platform_wheel_tag,
            stage_wheel_image,
        )

        if not set_platform_wheel_tag(build_data, target_name=self.target_name, version=version):
            return

        arch = get_image_arch()
        pkg_dir = Path(self.root) / "{pkg_under}"
        images_dir = pkg_dir / "images"
        image_path = images_dir / f"{image_name}-{{arch}}.qcow2"
        manifest_path = images_dir / f"manifest-{{arch}}.json"
        dockerfile_path = pkg_dir / "docker" / "Dockerfile"

        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        self.app.display_info(f"Ensuring image is up to date: {{image_path.name}}")
        self._snapshot_dir = stage_wheel_image(
            build_data,
            pkg_under="{pkg_under}",
            dockerfile=dockerfile_path,
            image_path=image_path,
            manifest_path=manifest_path,
            platform=f"linux/{{arch}}",
            log=logging.getLogger("{name}"),
        )
        self.app.display_info(f"Including image: {{image_path}}")

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        snap = getattr(self, "_snapshot_dir", None)
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)
            self._snapshot_dir = None
''',
        encoding="utf-8",
    )

    (pkg_dir / "__init__.py").write_text(
        f'''"""{name}: pre-built pristine VM image for quicksand."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Unpack

from quicksand_core import ResolvedImage, Sandbox, resolve_packaged_image
from quicksand_core._types import SandboxConfigParams

try:
    from importlib.metadata import version as _get_version

    __version__ = _get_version("{name}")
except Exception:
    __version__ = "0.0.0"

_PACKAGE_DIR = Path(__file__).parent
_IMAGES_DIR = _PACKAGE_DIR / "images"


class _{title}ImageProvider:
    """ImageProvider for the bundled {image_name} pristine image."""

    name = "{image_name}"
    type = "pristine"
    images_dir = _IMAGES_DIR

    def resolve(self, arch: str | None = None) -> ResolvedImage:
        return resolve_packaged_image(
            self.name, "{name}", _IMAGES_DIR, arch=arch, require_manifest=True
        )


image = _{title}ImageProvider()


class {class_name}(Sandbox):
    """Pre-configured Sandbox using the bundled {image_name} image."""

    def __init__(
        self,
        *,
        image: str = "{image_name}",
        progress_callback: Callable[[str, int, int], None] | None = None,
        save: str | None = None,
        workspace: str | Path | None = None,
        **kwargs: Unpack[SandboxConfigParams],
    ) -> None:
        super().__init__(
            image=image,
            progress_callback=progress_callback,
            save=save,
            workspace=workspace,
            **kwargs,
        )


__all__ = [
    "{class_name}",
    "__version__",
    "image",
]
''',
        encoding="utf-8",
    )

    (docker_dir / "Dockerfile").write_text(
        f"""FROM {base_image}

# Customize your image with standard Dockerfile instructions.
# No kernel, init system, or guest agent is needed — quicksand-kernel supplies them at boot.
""",
        encoding="utf-8",
    )

    (images_dir / ".gitignore").write_text(
        "*.qcow2\n*.buildhash\nmanifest*.json\n", encoding="utf-8"
    )

    print(f"Scaffolded pristine image package: {dest}")
    print()
    print("Next steps:")
    print(f"  1. Edit {dest / pkg_under / 'docker' / 'Dockerfile'}")
    print(f"  2. Build the wheel: uv build {dest}")
    return dest
