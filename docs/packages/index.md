# Packages

Quicksand is a monorepo with 14 packages organized into three groups.

## Runtime

| Package | What it is |
|---------|-----------|
| [quicksand](quicksand.md) | User-facing wrapper — re-exports core + images, CLI |
| [quicksand-core](quicksand-core.md) | Core VM sandbox implementation |
| [quicksand-qemu](quicksand-qemu.md) | Bundled QEMU binaries (per-platform) |
| [quicksand-kernel](quicksand-kernel.md) | Shared Linux kernel + initramfs (~15 MB: `quicksand-init`, guest agent, `/sbin/mke2fs`, modules) for booting OCI container images and pristine rootfs packages |
| [quicksand-smb](quicksand-smb.md) | Pure-Python SMB3 server for host-guest mounts |

## Images

| Package | What it is |
|---------|-----------|
| [quicksand-ubuntu](quicksand-ubuntu.md) | Ubuntu 24.04 headless (~48 MB wheel, PyPI) |
| [quicksand-alpine](quicksand-alpine.md) | Alpine 3.23 headless (~8 MB wheel, PyPI) |
| [quicksand-ubuntu-desktop](quicksand-ubuntu-desktop.md) | Ubuntu 24.04 + Xfce4 + Firefox ESR (~320 MB wheel) |
| [quicksand-alpine-desktop](quicksand-alpine-desktop.md) | Alpine 3.23 + Xfce4 + Chromium (~340 MB wheel) |
| [quicksand-agent](quicksand-agent.md) | Ubuntu 24.04 + Python 3.12, uv, build tools (~330 MB wheel) |
| [quicksand-cua](quicksand-cua.md) | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium (~770 MB wheel) |

## Dev tools

| Package | What it is |
|---------|-----------|
| [quicksand-image-tools](quicksand-image-tools.md) | CLI and API for building and scaffolding custom VM images |
| [quicksand-build-tools](quicksand-build-tools.md) | Shared build utilities for native binary bundling |
| [quicksand-gh-runners](quicksand-gh-runners.md) | GitHub Actions self-hosted runner management |
