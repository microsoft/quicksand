# Creating Images

This guide covers authoring publishable PyPI image packages. Before creating a package, decide whether you actually need one or whether booting a container image directly from an OCI registry is simpler.

## When to create a PyPI package vs. use an OCI image directly

| Use case | Recommended approach |
|----------|----------------------|
| Running an existing container image (`python:3.12-slim`, `ghcr.io/org/app:v1`) | **OCI image directly** (`Sandbox(image="python:3.12-slim")`) — zero packaging boilerplate, no Docker daemon required at runtime |
| Shipping a large image (>100 MB: browsers, ML stacks, large toolchains) | **OCI image directly** (or a private PEP 503 index) — public PyPI enforces a 100 MB wheel limit |
| Instant, offline-ready first boot with no registry pulls or first-boot `mke2fs` conversion | **PyPI image package** — pre-builds `image.qcow2` at wheel build time |
| Pinning the VM image in `pyproject.toml` / `uv.lock` alongside Python code (no container registry needed) | **PyPI image package** — `pip install my-image` or `Sandbox(image="pypi://my-image==1.0.0")` |
| Shipping a custom `Sandbox` subclass with defaults and helper methods in lockstep with the VM disk | **PyPI image package** — e.g. `AlpineDesktopSandbox`, `AgentSandbox`, `CuaSandbox` |
| Iterating on a local `Dockerfile` during development | **`quicksand dev build-image ./Dockerfile --name my-app`** (see [quicksand-image-tools](../packages/quicksand-image-tools.md)) |

All shipped image packages (`quicksand-ubuntu`, `quicksand-alpine`, `quicksand-agent`, `quicksand-cua`, `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`) are **pristine rootfs packages**: built from a standard `Dockerfile` via `quicksand-image-tools` and booted with the shared `quicksand-kernel` package. Once published to PyPI (or a private PEP 503 index via `QUICKSAND_PYPI_INDEX_URL`), users can either `pip install` the package or boot it directly with `Sandbox(image="pypi://<package-name>")` without modifying their virtualenv.

## Prerequisites

Install dev tools:
```bash
quicksand install dev
# or: pip install 'quick-sandbox[dev]'
```

This gives you the `quicksand dev` CLI with `scaffold` and `build-image` commands.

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
- `__init__.py` exports `image` (a `PackagedImageProvider`) and `QuicksandMylinuxSandbox` (a thin `Sandbox` subclass accepting `**kwargs`)
- `pyproject.toml` declares `quicksand-core` and `quicksand-kernel` dependencies, registers the `quicksand.images` entry point, and enables `[tool.hatch.build.hooks.quicksand-image]` (provided by `quicksand-image-tools`) to build `images/<arch>/image.qcow2` + `manifest.json` during `uv build`

Reference: `packages/contrib/quicksand-ubuntu/` and `packages/contrib/quicksand-agent/` for complete examples.

## Release integration

All image packages build via Docker on hosted Linux x64 (`ubuntu-24.04`) and arm64 (`ubuntu-24.04-arm`) runners — no self-hosted KVM runners required.
