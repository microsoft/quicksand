# Packages

Quicksand is a monorepo with 14 Python packages.

## Runtime

| Package | What it is |
|---------|-----------|
| [quick-sandbox](quicksand.md) | User-facing package: `quicksand` import, optional sandbox classes, and CLI |
| [quicksand-core](quicksand-core.md) | Core VM sandbox implementation |
| [quicksand-qemu](quicksand-qemu.md) | Bundled QEMU binaries (per-platform) |
| [quicksand-kernel](quicksand-kernel.md) | Shared Linux kernel + initramfs (~15 MB: `quicksand-init`, guest agent, `/sbin/mke2fs`, modules) for booting OCI container images and pristine rootfs packages |
| [quicksand-net](quicksand-net.md) | Bundled host-side Go userspace network stack enforcing `NetworkPolicy`, DNS filtering, port forwards, and SMB relay |
| [quicksand-smb](quicksand-smb.md) | Pure-Python SMB3 server for host-guest mounts |

## Contrib Sandboxes

| Package | Backing image | What it is |
|---------|--------------|-----------|
| [quicksand-ubuntu](quicksand-ubuntu.md) | Bundled PyPI wheel (~48 MB) | `UbuntuSandbox` — Ubuntu 24.04 headless |
| [quicksand-alpine](quicksand-alpine.md) | Bundled PyPI wheel (~8 MB) | `AlpineSandbox` — Alpine 3.23 headless |
| [GHCR-backed packages](oci-images.md) | `ghcr.io/microsoft/quicksand/*` | `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, `quicksand-cua` (pure-Python wrapper wheels pinned to per-package GHCR OCI tags) |

## Dev tools

| Package | What it is |
|---------|-----------|
| [quicksand-image-tools](quicksand-image-tools.md) | CLI and API for building and scaffolding custom VM images |
| [quicksand-build-tools](quicksand-build-tools.md) | Shared build utilities for native binary bundling |
