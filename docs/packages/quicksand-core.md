# Quicksand Core

This package provides the core implementation for the [quicksand](https://github.com/microsoft/quicksand) VM harness.

It includes the abstractions for running VMs that AI agents can interact with, including command execution, file operations, and state checkpointing. Most users should install `quick-sandbox` with QEMU and image extras instead.

## Installation

For most users, install the main package (includes `quicksand-kernel` and bundled QEMU):

```bash
pip install quick-sandbox
```

To opt out of bundled QEMU and use your system's QEMU (**7.2 or newer** for networked sandboxes including the default `NetworkPolicy.deny_all()`; older builds only support `network=False`) instead (automatically includes `quicksand-net` on supported platforms):

```bash
pip install quicksand-core quicksand-kernel
```

For `quicksand-core` only (no bundled QEMU or kernel; still includes `quicksand-net` on supported platforms):

```bash
pip install quicksand-core
```

## Core Exports

This package exports the core building blocks:

```python
from quicksand_core import (
    # Main classes
    Sandbox,
    SandboxUser,
    Mount,
    MountController,
    MountHandle,
    Forward,
    ForwardBinding,
    PortForwardsController,
    Host,
    Guest,
    NetworkPolicy,
    NetworkController,
    NetworkTarget,
    PUBLIC,
    LAN,
    NetworkRule,
    Egress,
    Ingress,
    RuleAction,
    ExecuteResult,
    BootTiming,
    # Save and image config support
    SaveManifest,
    ImageConfig,
    # Dockerless OCI images
    OciImageNotFoundError,
    OciImageRef,
    is_oci_ref,
    parse_oci_ref,
    pull_oci_image,
    # PyPI image wheels
    PypiImageRef,
    is_pypi_ref,
    parse_pypi_ref,
    pull_pypi_image,
    # Image resolution
    ResolvedImage,
    # Runtime management
    get_runtime,
    RuntimeInfo,
    is_runtime_available,
    # Accelerator detection
    get_accelerator,
    detect_accelerator,
    AcceleratorStatus,
    Accelerator,
    # Platform configuration
    get_platform_config,
    PlatformConfig,
    # Architecture/OS types
    Architecture,
    MachineType,
    OS,
)
```

## Usage with Dockerless OCI or Custom Images

```python
import asyncio
from quicksand_core import Sandbox

async def main():
    # Boot any OCI registry image without Docker (requires quicksand-kernel)
    async with Sandbox(image="python:3.12-slim", memory="1G", cpus=2) as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```

## Features

- **Zero-Docker OCI booting**: Pulls any OCI image over HTTPS, merges layers in Python, and builds an ext4 rootfs in a one-shot `quicksand-kernel` VM
- **PyPI image packages (`pypi://`)**: Boot published image wheels on demand, cached under `~/.quicksand/cache/pypi/`
- **Real VM isolation**: Hypervisor-level isolation (KVM, HVF, WHPX)
- **Cross-platform**: Linux, macOS, Windows
- **Streaming commands**: Incremental stdin and output, with backpressure, EOF, and cancellation; direct argv execution for shell-less/distroless images
- **Guest users**: Create/delete OS accounts and run commands with user-specific identity and home directories inside one VM
- **Platform abstraction**: Automatic detection of accelerators and machine types
- **Save and load**: Save VM disk state to a directory and load it on any machine
- **File sharing**: CIFS mounts via `quicksand-smb` (pure-Python SMB3 server: a dedicated per-sandbox child subprocess on a private Unix domain socket on macOS/Linux, or an in-process loopback TCP listener on Windows with no admin rights required, relayed through `quicksand-net`) and virtio-9p mounts
- **Performance optimizations**:
  - io_uring disk AIO (~50% lower latency on Linux)
  - IOThreads for better concurrent disk I/O (all platforms)

All images include streaming stdin, guest-user APIs, argv execution, and native mount/resize syscalls.

## For Most Users

Install `quick-sandbox` with a bundled image for zero-configuration usage:

```bash
pip install 'quick-sandbox[ubuntu]'
```

```python
import asyncio
from quicksand import UbuntuSandbox

async def main():
    async with UbuntuSandbox() as sb:
        result = await sb.execute("ls -la /")
        print(result.stdout)

asyncio.run(main())
```

## License

MIT
