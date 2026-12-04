# Packages

Quicksand is a monorepo with 10 Python packages plus 4 multi-arch GHCR OCI images.

## Runtime

| Package | What it is |
|---------|-----------|
| [quicksand](quicksand.md) | User-facing wrapper — re-exports core + images, CLI |
| [quicksand-core](quicksand-core.md) | Core VM sandbox implementation |
| [quicksand-qemu](quicksand-qemu.md) | Bundled QEMU binaries (per-platform) |
| [quicksand-kernel](quicksand-kernel.md) | Shared Linux kernel + initramfs (~15 MB: `quicksand-init`, guest agent, `/sbin/mke2fs`, modules) for booting OCI container images and pristine rootfs packages |
| [quicksand-smb](quicksand-smb.md) | Pure-Python SMB3 server for host-guest mounts |

## Images

| Image | Distribution | What it is |
|-------|-------------|-----------|
| [quicksand-ubuntu](quicksand-ubuntu.md) | PyPI wheel (~48 MB) | Ubuntu 24.04 headless |
| [quicksand-alpine](quicksand-alpine.md) | PyPI wheel (~8 MB) | Alpine 3.23 headless |
| [OCI Images (GHCR)](oci-images.md) | `ghcr.io/microsoft/quicksand/*` | `alpine-desktop`, `ubuntu-desktop`, `agent`, `cua` (>100 MB multi-arch OCI images) |

## Dev tools

| Package | What it is |
|---------|-----------|
| [quicksand-image-tools](quicksand-image-tools.md) | CLI and API for building and scaffolding custom VM images |
| [quicksand-build-tools](quicksand-build-tools.md) | Shared build utilities for native binary bundling |
| [quicksand-gh-runners](quicksand-gh-runners.md) | GitHub Actions self-hosted runner management |
