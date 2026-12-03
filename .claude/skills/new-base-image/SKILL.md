---
name: new-base-image
description: >
  How to create pristine image packages that bundle a VM rootfs built from a
  Dockerfile and booted with quicksand-kernel. Use when creating a new image
  package like quicksand-ubuntu or quicksand-alpine, scaffolding an image
  package, or modifying Dockerfiles for image builds.
---

# Creating Image Packages

All shipped quicksand image packages (`quicksand-ubuntu`, `quicksand-alpine`, `quicksand-agent`, `quicksand-cua`, `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`) are **pristine rootfs packages**: built from a standard `Dockerfile` via `quicksand-image-tools` and booted with the shared `quicksand-kernel` package (which supplies the Linux kernel, initramfs, `quicksand-init`, and `quicksand-guest-agent`).

## Quick Start

Use the scaffolding tool:

```bash
quicksand dev scaffold quicksand-{name} --from ubuntu:24.04
```

This creates `quicksand-{name}/` with a starter `Dockerfile`, `hatch_build.py`, `__init__.py`, and `pyproject.toml`. Customize the Dockerfile and build with `uv build`.

## Package Structure

```
quicksand-{name}/
├── pyproject.toml
├── hatch_build.py              # Calls quicksand_image_tools.build_image() during `uv build`
├── README.md
└── quicksand_{name}/
    ├── __init__.py             # Python API (resolve_packaged_image + Sandbox subclass)
    ├── images/                 # Built <name>-<arch>.qcow2 + manifest.json (git-ignored)
    └── docker/
        ├── Dockerfile
        └── [optional files, e.g. boot script at /etc/quicksand/boot]
```

## Dockerfile Requirements

No kernel, init system, or guest agent is needed in the Dockerfile — `quicksand-kernel` provides them at boot. Write a normal Dockerfile:

```dockerfile
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates sudo \
    && rm -rf /var/lib/apt/lists/*
```

If the image needs background services at boot (such as Xorg/Xfce4 or Xvfb/Chromium), install an executable script at `/etc/quicksand/boot`. `quicksand-init` spawns `/etc/quicksand/boot` in the background after `switch_root` and logs to `/var/log/quicksand-boot.log`.

OCI `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD` from the Dockerfile are captured in `manifest.json` during build and applied automatically at runtime.

## Python API (__init__.py)

Reference: `packages/contrib/quicksand-ubuntu/quicksand_ubuntu/__init__.py`

Must export:
- `image` — provider with `type = "pristine"` calling `resolve_packaged_image(...)` (registered as `quicksand.images` entry point)
- `{Name}Sandbox` — `Sandbox` subclass with default `image` kwarg

## pyproject.toml

```toml
[project]
name = "quicksand-{name}"
version = "0.1.0"
dependencies = [
    "quicksand-core>=0.14.1,<0.15.0",
    "quicksand-kernel>=0.1.0,<0.2.0",
]

[build-system]
requires = ["hatchling", "quicksand-image-tools", "quicksand-core", "quicksand-qemu"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["quicksand_{name}"]
artifacts = [
    "quicksand_{name}/images/*.qcow2",
    "quicksand_{name}/images/manifest.json",
]
exclude = [
    "quicksand_{name}/docker",
]

[tool.hatch.build.targets.wheel.hooks.custom]

[project.entry-points."quicksand.images"]
{name} = "quicksand_{name}:image"
```

[tool.hatch.build.targets.wheel.hooks.custom]

[project.entry-points."quicksand.images"]
{distro} = "quicksand_{distro}:image"
```

## hatch_build.py

Reference: `packages/contrib/quicksand-ubuntu/hatch_build.py`

The build hook detects architecture, sets platform-specific wheel tags, and builds the Docker image if the qcow2 doesn't exist yet.

## Release

The release pipeline automatically discovers base image packages via `provider.type = "base"` on the `quicksand.images` entry point. No manual registration needed.

## Testing

```bash
uv build --package quicksand-{distro}
```

```python
from quicksand_{distro} import {Distro}Sandbox

async with {Distro}Sandbox() as sb:
    result = await sb.execute("cat /etc/os-release")
    print(result.stdout)
```
