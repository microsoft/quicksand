# Installation

*See [Under the Hood: Installation](../under-the-hood/01-installation.md) for how these packages map to QEMU binaries and disk images.*

## Install quicksand

Install directly from PyPI to boot any OCI or Docker container image in a real hardware-isolated Linux VM. Bundled QEMU and `quicksand-kernel` are included by default. No Docker daemon and no root required:

```bash
pip install quick-sandbox
```

Or include pre-built offline base images (`alpine` ~8 MB, `ubuntu` ~48 MB):

```bash
pip install 'quick-sandbox[alpine,ubuntu]'
```

This installs the core Python library, CLI, `quicksand-kernel`, and bundled `quicksand-qemu` on supported platforms (macOS ARM64, Linux x86_64/ARM64, Windows x86_64/ARM64). On those platforms, no system QEMU installation is needed.

Packages whose platform wheels fit under PyPI's 100 MB limit (`quicksand-qemu`,
`quicksand-kernel`, `quicksand-alpine`, and `quicksand-ubuntu`) publish full
platform wheels directly to PyPI. Larger image packages (>100 MB:
`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, and
`quicksand-cua`) are published to PyPI as small stubs and download their full
platform wheel on first use from the
[Quicksand index](https://microsoft.github.io/quicksand/simple/). Both automatic
downloads and `quicksand install` require `pip` in that Python environment
(`uv venv --seed` when using uv). Use the CLI to fetch images before first use. Set
`QUICKSAND_AUTO_INSTALL=0` to disable automatic image downloads.

To declare it as a dependency in your `pyproject.toml`:

```toml
[project]
dependencies = [
    "quick-sandbox",  # or "quick-sandbox[alpine,ubuntu]" for offline images
]
```

## Install optional images

Bundled QEMU and `quicksand-kernel` are installed automatically with `quick-sandbox`. Use the `quicksand install` CLI to add optional pre-built images (or reinstall/upgrade `qemu` or `kernel`).
See [Requirements](#requirements) for platform compatibility.

```bash
quicksand install alpine     # Alpine 3.23 headless (~8 MB)
quicksand install ubuntu     # Ubuntu 24.04 headless (~48 MB)
```

That's enough to start using Quicksand:

```python
from quicksand import Sandbox

# Boot any OCI registry image without Docker
async with Sandbox(image="docker://python:3.12-slim") as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)

# Or boot an offline pre-built base image
async with Sandbox(image="ubuntu") as sb:
    result = await sb.execute("echo hello")
    print(result.stdout)
```

## Available packages

### QEMU (`quicksand install qemu`)

| | macOS ARM64 | Linux ARM64 | Linux x86_64 | Windows x86_64 | Windows ARM64 |
|---|---|---|---|---|---|
| Download | 15 MB | 16 MB | 16 MB | 44 MB | 35 MB |

### Shared Kernel (`quicksand install kernel`)

`quicksand-kernel` (~15 MB wheel) bundles Alpine's `linux-virt` kernel (~10 MB) and an initramfs (~4 MB) containing `quicksand-init`, the static guest agent, `/sbin/mke2fs`, and virtio/ext4/9p/cifs/desktop kernel modules. Every OCI container image, local build, and shipped image package boots with `quicksand-kernel`.

### Pre-built Images

| Image | CLI alias | Approx. wheel size | PyPI / Releases | Display |
|-------|-----------|--------------------|-----------------|---------|
| `alpine` | `alpine` | ~8 MB | Direct PyPI wheel | No |
| `ubuntu` | `ubuntu` | ~48 MB | Direct PyPI wheel | No |
| `alpine-desktop` | `alpine-desktop` | ~340 MB | PyPI stub + GitHub Releases | Yes |
| `ubuntu-desktop` | `ubuntu-desktop` | ~320 MB | PyPI stub + GitHub Releases | Yes |
| `quicksand-agent` | `agent` | ~330 MB | PyPI stub + GitHub Releases | No |
| `quicksand-cua` | `cua` | ~770 MB | PyPI stub + GitHub Releases | No |

`quicksand install` accepts multiple names, for example
`quicksand install qemu ubuntu alpine`.

Alpine is smaller and boots faster. Ubuntu has a larger package ecosystem. Desktop images add a graphical Xfce4 environment for screenshot/keyboard/mouse interaction. The agent sandbox images are pre-configured agent environments with Python 3.12, browser automation tools, and common AI agent dependencies. All shipped images are standalone pristine rootfs packages that depend on `quicksand-kernel` at boot.

## Verify the installation

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="docker://alpine:3.23") as sb:
        result = await sb.execute("uname -a")
        print(result.stdout)

asyncio.run(main())
```

If this prints a Linux kernel version, everything is working.

## Requirements

- **Python 3.11+**
- **macOS, Linux, or Windows.** Hardware acceleration is auto-detected (HVF on macOS, KVM on Linux, WHPX on Windows). Software emulation (TCG) is used as a fallback but is much slower.
- **No root/admin.** QEMU runs as a normal user process.
- **No Docker required for running images.** OCI registry images are pulled over HTTPS and converted to ext4 inside a one-shot `quicksand-kernel` VM with zero Docker dependency. Docker is only needed if you want to *build* custom Dockerfiles locally with `quicksand dev build-image`.

Use native ARM64 Python on Windows ARM64. The current Windows QEMU wheels each
contain one architecture; emulated x86_64 Python selects the x64 wheel rather
than the ARM64 binaries needed by the host. Linux quicksand-qemu 0.5.12 wheels require
glibc 2.38 or newer; on older Linux distributions, install system QEMU **7.2 or newer**
(required for `-netdev stream` networking, including the default `NetworkPolicy.MOUNTS_ONLY`;
older system QEMU builds only work with `network=NetworkPolicy.NONE`).

## Building from a local Dockerfile

To run existing registry images, you only need `quick-sandbox`. No Docker daemon and no root required.

To build from a local `Dockerfile`, install the `dev` extra (which requires Docker on the host):

```bash
pip install 'quick-sandbox[dev]'
quicksand dev build-image ./Dockerfile --name my-tool
```

See [Docker & OCI Images](docker-images.md) for the full guide covering registry images, custom Dockerfiles, and registry authentication.

## Using system QEMU (opt out of bundled QEMU)

If you prefer your system's QEMU (`brew install qemu`, `apt install qemu-system`) or run on a host without a bundled QEMU wheel (such as Intel macOS or Alpine/musl Linux), install `quicksand-core` and `quicksand-kernel` instead of `quick-sandbox`:

```bash
pip install quicksand-core quicksand-kernel
```

Quicksand automatically detects `qemu-system-x86_64` / `qemu-system-aarch64` on `PATH` when `quicksand-qemu` is not installed. System QEMU **7.2 or newer** (supporting `-netdev stream`) is required for networked sandboxes, including the default `NetworkPolicy.MOUNTS_ONLY`; older system QEMU builds (such as Ubuntu 22.04's QEMU 6.2) can only run `network=NetworkPolicy.NONE` unless upgraded or paired with `quicksand-qemu`. On Intel macOS (macOS 13.0+), `pip install quick-sandbox` still installs the prebuilt `universal2` `quicksand-net` wheel and automatically skips only `quicksand-qemu` via an environment marker, falling back to system QEMU.
