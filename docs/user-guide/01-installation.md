# Installation

*See [Under the Hood: Installation](../under-the-hood/01-installation.md) for how packages map to bundled QEMU binaries, the shared kernel, and disk images.*

## Install quicksand

Install directly from PyPI to boot any OCI or Docker container image in a real hardware-isolated Linux VM. Everything needed to run Linux VMs — including QEMU and the guest Linux kernel — is bundled by default, with no Docker daemon and no root privileges required:

```bash
pip install quick-sandbox
```

Or include any of Quicksand's pre-built sandbox packages (`alpine`, `ubuntu`, `alpine-desktop`, `ubuntu-desktop`, `agent`, `cua`, or `all`):

```bash
pip install 'quick-sandbox[alpine,ubuntu]'
```

This installs the Python library, CLI, guest Linux kernel, and bundled QEMU on supported platforms (macOS ARM64, Linux x86_64/ARM64, Windows x86_64/ARM64). On those platforms, no system QEMU installation is needed.

All six official environments are first-class PyPI packages that export a pre-configured `Sandbox` subclass (`AlpineSandbox`, `UbuntuSandbox`, `AlpineDesktopSandbox`, `UbuntuDesktopSandbox`, `AgentSandbox`, `CuaSandbox`). `quicksand-alpine` and `quicksand-ubuntu` bundle their disk images inside the wheel for offline first boot; the four larger packages (`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, `quicksand-cua`) are pure-Python wrappers pinned to their matching multi-arch OCI image on GitHub Container Registry (`ghcr.io/microsoft/quicksand/<name>:<version>`), which you can also pass directly to `Sandbox(image=...)` with no extra `pip install`.

To declare it as a dependency in your `pyproject.toml`:

```toml
[project]
dependencies = [
    "quick-sandbox",  # or "quick-sandbox[alpine,ubuntu,agent]" etc.
]
```

## Install optional packages

Install any pre-built sandbox package as a `quick-sandbox` extra with `pip` (see [Requirements](#requirements) for platform compatibility):

```bash
pip install 'quick-sandbox[alpine]'          # AlpineSandbox (bundled wheel, ~8 MB)
pip install 'quick-sandbox[ubuntu]'          # UbuntuSandbox (bundled wheel, ~48 MB)
pip install 'quick-sandbox[alpine-desktop]'  # AlpineDesktopSandbox (GHCR OCI-backed)
pip install 'quick-sandbox[ubuntu-desktop]'  # UbuntuDesktopSandbox (GHCR OCI-backed)
pip install 'quick-sandbox[agent]'           # AgentSandbox (GHCR OCI-backed)
pip install 'quick-sandbox[cua]'             # CuaSandbox (GHCR OCI-backed)
```

Or pre-pull any OCI or PyPI image into the local cache (`~/.quicksand/cache/`) without installing extra Python packages:

```bash
quicksand pull python:3.12-slim
quicksand pull pypi://quicksand-alpine
quicksand pull ghcr.io/microsoft/quicksand/ubuntu-desktop
```

That's enough to start using Quicksand:

```python
from quicksand import AlpineSandbox, Sandbox

# Boot any OCI registry image without Docker
async with Sandbox(image="python:3.12-slim") as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)

# Or use an installed pre-built sandbox package
async with AlpineSandbox() as sb:
    result = await sb.execute("echo hello")
    print(result.stdout)
```

## Available packages

### QEMU (`quicksand-qemu`, bundled with `quick-sandbox`)

| | macOS ARM64 | Linux ARM64 | Linux x86_64 | Windows x86_64 | Windows ARM64 |
|---|---|---|---|---|---|
| Download | 15 MB | 16 MB | 16 MB | 44 MB | 35 MB |

### Pre-built Packages

| Extra | Sandbox class | Backing image | Display |
|-------|---------------|---------------|---------|
| `alpine` | `AlpineSandbox` | Bundled PyPI wheel (~8 MB, offline) | No |
| `ubuntu` | `UbuntuSandbox` | Bundled PyPI wheel (~48 MB, offline) | No |
| `alpine-desktop` (`desktop`) | `AlpineDesktopSandbox` | `ghcr.io/microsoft/quicksand/alpine-desktop` | Yes |
| `ubuntu-desktop` | `UbuntuDesktopSandbox` | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Yes |
| `agent` | `AgentSandbox` | `ghcr.io/microsoft/quicksand/agent` | No |
| `cua` | `CuaSandbox` | `ghcr.io/microsoft/quicksand/cua` | No |

You can combine multiple extras in one install, for example `pip install 'quick-sandbox[ubuntu,alpine,agent]'`.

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
- **No Docker required for running images.** Container images from OCI registries run directly without Docker installed. Docker is only needed to *build* custom Dockerfiles locally with `quicksand dev build-image`.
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

Quicksand automatically detects `qemu-system-x86_64` / `qemu-system-aarch64` on `PATH` when bundled QEMU is not installed. System QEMU **7.2 or newer** (supporting `-netdev stream`) is required for networked sandboxes, including the default `NetworkPolicy.deny_all()`; older system QEMU builds (such as Ubuntu 22.04's QEMU 6.2) can only run `network=False` unless upgraded or paired with `quicksand-qemu`. On Intel macOS (macOS 13.0+), `pip install quick-sandbox` still installs the prebuilt `universal2` `quicksand-net` wheel and automatically skips only bundled QEMU via an environment marker, falling back to system QEMU.
