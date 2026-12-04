# Creating Images

If you just want to run an existing OCI registry image without building a Dockerfile, pass `image="docker://..."` directly to `Sandbox`. No Docker daemon is required (see [Docker & OCI Images](../user-guide/docker-images.md)). To build a custom local image or portable `.qsi` archive from a Dockerfile, use `quicksand dev build-image` (see [quicksand-image-tools](../packages/quicksand-image-tools.md)). It stores the container filesystem unmodified and boots it with `quicksand-kernel`, so no kernel, init system, or guest agent needs to be added.

This guide covers authoring publishable image packages. All shipped image packages (`quicksand-ubuntu`, `quicksand-alpine`, `quicksand-agent`, `quicksand-cua`, `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`) are **pristine rootfs packages**: built from a standard `Dockerfile` via `quicksand-image-tools` and booted with the shared `quicksand-kernel` package.

## Prerequisites

Install dev tools:
```bash
quicksand install dev
# or: pip install 'quick-sandbox[dev]'
```

This gives you the `quicksand dev` CLI with `scaffold`, `build-image`, and `export-image` commands.

---

## Scaffold a new image package

```bash
quicksand dev scaffold quicksand-mylinux --from ubuntu:24.04
```

This creates `quicksand-mylinux/` with a starter `Dockerfile`, `__init__.py`, and `pyproject.toml`. Use `--output-dir` to control where the package is created (defaults to `./<name>`).

## Customize the Dockerfile

Edit `quicksand-mylinux/quicksand_mylinux/docker/Dockerfile`. No kernel, init system, or guest agent is needed — `quicksand-kernel` supplies them at boot:

```dockerfile
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates sudo \
    && rm -rf /var/lib/apt/lists/*
```

If your image needs background services started on boot (such as Xorg/Xfce4 or Xvfb/Chromium), install an executable script at `/etc/quicksand/boot`. `quicksand-init` runs it in the background after `switch_root` and logs output to `/var/log/quicksand-boot.log`.

OCI `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD` from the Dockerfile are captured in `manifest.json` during build and exposed on `sb.image_config`. `ENV` and `WORKDIR` are applied automatically to `execute()` calls, while `USER`, `ENTRYPOINT`, and `CMD` are recorded as metadata (pass `user=sb.image_config.user` explicitly if you want to drop privileges).

## Build and test

```bash
cd quicksand-mylinux
uv build
uv pip install dist/*.whl
cd ..  # run from outside the source tree so Python imports the installed wheel
```

The hatch build hook runs `quicksand_image_tools.build_image()` automatically: Docker build, export rootfs, create ext4, convert to qcow2, and write `manifest.json`. No KVM or QEMU is needed at build time.

To boot the wheel in a smoke test, make sure QEMU is installed (`quicksand install qemu` or a system QEMU binary):

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="mylinux") as sb:
        print((await sb.execute("cat /etc/os-release")).stdout)

asyncio.run(main())
```

## Key files

- `docker/Dockerfile` is the VM rootfs definition
- `__init__.py` exports `image` (an `ImageProvider` with `type = "pristine"` calling `resolve_packaged_image(...)`) and `QuicksandMylinuxSandbox` (a thin `Sandbox` subclass accepting `**kwargs`)
- `pyproject.toml` declares `quicksand-core` and `quicksand-kernel` dependencies, registers the `quicksand.images` entry point, and enables `[tool.hatch.build.hooks.quicksand-image]` (provided by `quicksand-image-tools`) to build `images/<arch>/image.qcow2` + `manifest.json` during `uv build`

Reference: `packages/contrib/quicksand-ubuntu/` and `packages/contrib/quicksand-agent/` for complete examples.

## Release integration

All image packages build via Docker on hosted Linux x64 (`ubuntu-24.04`) and arm64 (`ubuntu-24.04-arm`) runners — no self-hosted KVM runners required.
