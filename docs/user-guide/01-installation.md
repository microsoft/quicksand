# Installation

*See [Under the Hood: Installation](../under-the-hood/01-installation.md) for how packages map to bundled QEMU binaries, the shared kernel, and disk images.*

## Install quicksand

Add `quick-sandbox` as a Python dependency to boot any Docker or OCI container image in a hardware-isolated Linux VM on macOS, Windows, or Linux. Your users install your package like any other Python tool, with no Docker daemon, WSL2, or root privileges required:

```bash
uv add quick-sandbox  # or: pip install quick-sandbox
```

Or include pre-built sandbox extras (see [Pre-built Packages](#pre-built-packages)):

```bash
uv add 'quick-sandbox[alpine,ubuntu]'
```

This installs the Python library, CLI, guest Linux kernel, and bundled QEMU on supported platforms (macOS ARM64, Linux x86_64/ARM64, Windows x86_64/ARM64), so no system QEMU installation is needed.

Pre-built environments (`AlpineSandbox`, `UbuntuSandbox`, etc.) are available as `quick-sandbox` extras: `alpine` and `ubuntu` bundle their disk images in PyPI wheels (no download at runtime), while the four larger packages wrap multi-arch GHCR OCI images (see [OCI Images](../packages/oci-images.md)).

To declare it as a dependency in your `pyproject.toml`:

```toml
[project]
dependencies = [
    "quick-sandbox",  # or "quick-sandbox[alpine,ubuntu,agent]" etc.
]
```

## Pre-pulling images without extras

Pre-pull any OCI or PyPI image into the local cache (`$QUICKSAND_HOME/cache/`, default `~/.quicksand/cache/`) without installing extra Python packages:

```bash
quicksand pull python:3.12-slim
quicksand pull pypi://quicksand-alpine
quicksand pull ghcr.io/microsoft/quicksand/ubuntu-desktop
```

`quicksand pull` caches the image without installing a Python package. Use `Sandbox` with the same reference and `PullPolicy.Never` to require a local copy:

```python
from quicksand import PullPolicy, Sandbox

# Boot the pre-pulled image without Docker or a registry request
async with Sandbox(image="python:3.12-slim", pull=PullPolicy.Never) as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)

# Or use the PyPI image without the alpine extra
async with Sandbox(image="pypi://quicksand-alpine", pull=PullPolicy.Never) as sb:
    result = await sb.execute("echo hello")
    print(result.stdout)
```

## Available packages

### QEMU (`quicksand-qemu`, bundled with `quick-sandbox`)

| | macOS ARM64 | Linux ARM64 | Linux x86_64 | Windows x86_64 | Windows ARM64 |
|---|---|---|---|---|---|
| Download | 15 MB | 16 MB | 16 MB | 44 MB | 35 MB |

### Pre-built Packages

Install any extra via `uv add 'quick-sandbox[<extra>]'`. If you used `quick-sandbox[all]`, replace it with the extras you need, for example `quick-sandbox[ubuntu,alpine,agent]`.

| Extra | Sandbox class | Backing image | Display |
|-------|---------------|---------------|---------|
| `alpine` | `AlpineSandbox` | Bundled PyPI wheel (~8 MB, no download) | No |
| `ubuntu` | `UbuntuSandbox` | Bundled PyPI wheel (~48 MB, no download) | No |
| `alpine-desktop` (`desktop`) | `AlpineDesktopSandbox` | `ghcr.io/microsoft/quicksand/alpine-desktop` | Yes |
| `ubuntu-desktop` | `UbuntuDesktopSandbox` | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Yes |
| `agent` | `AgentSandbox` | `ghcr.io/microsoft/quicksand/agent` | No |
| `cua` | `CuaSandbox` | `ghcr.io/microsoft/quicksand/cua` | No |

Alpine is smaller and boots faster. Ubuntu has a larger package ecosystem. Desktop packages add a graphical Xfce4 environment for screenshot, keyboard, and mouse interaction. `quicksand-agent` and `quicksand-cua` provide pre-configured Python 3.12 and browser automation environments.

## Verify the installation

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="alpine:3.23") as sb:
        result = await sb.execute("uname -a")
        print(result.stdout)

asyncio.run(main())
```

If this prints a Linux kernel version, everything is working.

## Requirements

- **Python 3.11+**
- **macOS, Linux, or Windows.** Hardware acceleration is auto-detected (HVF on macOS, KVM on Linux, WHPX on Windows). Software emulation (TCG) is used as a fallback but is much slower.
- **No root privileges required.** Runs as a normal user process with no administrator or `sudo` rights.
- **No Docker required for running images.** Container images from OCI registries run directly without Docker installed. `quicksand dev build-image` requires Docker to build a Dockerfile or export an image from the local Docker daemon.
- **Windows ARM64:** Use native ARM64 Python rather than emulated x86_64 Python so hardware acceleration and the matching ARM64 runtime are selected.
- **Older Linux distributions:** The bundled QEMU requires glibc 2.38 or newer. On older distributions, install system QEMU **7.2 or newer** (required for `-netdev stream` networking, including the default `NetworkPolicy.deny_all()`; older system QEMU builds only work with `network=False`).

## Building from a local Dockerfile

To run existing registry images, you only need `quick-sandbox`. No Docker daemon and no root privileges required.

To build from a local `Dockerfile`, install the `dev` extra (which requires Docker on the host):

```bash
pip install 'quick-sandbox[dev]'
quicksand dev build-image ./Dockerfile --name my-tool
```

See [Docker & OCI Images](docker-images.md) for the full guide covering registry images, custom Dockerfiles, and registry authentication.

## Using system QEMU (opt out of bundled QEMU)

If you prefer your system's QEMU (`brew install qemu`, `apt install qemu-system`) or run on a host without a bundled QEMU package (such as Intel macOS or Alpine/musl Linux), install `quicksand-core` and `quicksand-kernel` directly instead of `quick-sandbox`:

```bash
pip install quicksand-core quicksand-kernel
```

Quicksand auto-detects `qemu-system-x86_64` / `qemu-system-aarch64` on `PATH` (system QEMU **7.2+** is required for networked sandboxes; older builds only support `network=False`). See [Under the Hood: Installation](../under-the-hood/01-installation.md) for platform markers (including Intel macOS) and glibc details.
