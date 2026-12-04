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

This creates `quicksand-{name}/` with a starter `Dockerfile`, `__init__.py`, and `pyproject.toml`. Customize the Dockerfile and build with `uv build`.

## Package Structure

```
quicksand-{name}/
├── pyproject.toml              # Enables [tool.hatch.build.hooks.quicksand-image]
├── README.md
└── quicksand_{name}/
    ├── __init__.py             # Python API (resolve_packaged_image + Sandbox subclass)
    ├── images/                 # Built <arch>/image.qcow2 + <arch>/manifest.json (git-ignored)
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

OCI `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD` from the Dockerfile are captured in `manifest.json` during build and exposed on `sb.image_config`. `ENV` and `WORKDIR` are applied automatically to `execute()` calls, while `USER`, `ENTRYPOINT`, and `CMD` are recorded as metadata (pass `user=sb.image_config.user` explicitly if you want to drop privileges).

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
    "quicksand-core>=0.14.4,<0.15.0",
    "quicksand-kernel>=0.1.0,<0.2.0",
]

[build-system]
requires = [
    "hatchling",
    "quicksand-image-tools>=0.7.0,<0.8.0",
    "quicksand-core>=0.14.4,<0.15.0",
]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["quicksand_{name}"]

[tool.hatch.build.hooks.quicksand-image]
# Optional hook settings:
# min-fs-size-mb = 5120
# forward-python-indexes = true
# browser-ca-distrust = "chromium"  # or "firefox"

[project.entry-points."quicksand.images"]
{name} = "quicksand_{name}:image"
```

## Build Hook Plugin

`quicksand-image-tools` registers the `quicksand-image` Hatchling build hook plugin (`quicksand_image_tools/hatch_plugin.py`), so image packages do not need a `hatch_build.py` file.

For sdists, the plugin excludes generated disks/manifests while keeping `docker/`. For wheels, it excludes `docker/` and stale `images/` files, calls `set_platform_wheel_tag(...)`, builds `images/<arch>/image.qcow2` and `images/<arch>/manifest.json` with `platform=f"linux/{arch}"`, and adds an atomic snapshot of both via `build_data["force_include"]`. Pure-wheel builds (`QUICKSAND_PURE_WHEEL=1`) skip building and leave `force_include` untouched so no fat artifacts leak into the `py3-none-any` stub.

## Release

To release a new image package for both x64 and ARM64:
1. Register its build runners in the root `pyproject.toml` under `[tool.uvr.runners]` (mapping the package to both `ubuntu-24.04` and `ubuntu-24.04-arm`, staying aligned with `uvr_hooks.py`).
2. `uvr_hooks.py` automatically discovers pure-wheel candidates by scanning `packages/contrib/` for packages using `[tool.hatch.build.hooks.quicksand-image]` (or a custom wheel hook).

## Testing

```bash
uv build --package quicksand-{name}
```

```python
from quicksand_{name} import Quicksand{Name}Sandbox

async with Quicksand{Name}Sandbox() as sb:
    result = await sb.execute("cat /etc/os-release")
    print(result.stdout)
```
