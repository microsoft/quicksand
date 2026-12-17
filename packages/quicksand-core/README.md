# Quicksand Core

Core VM harness for [quicksand](https://github.com/microsoft/quicksand), providing the `Sandbox` API for command execution, file mounts, network policies, port forwarding, and state checkpointing.

## Installation

Most users should install `quick-sandbox` (includes bundled QEMU, `quicksand-kernel`, and `quicksand-net`):

```bash
pip install quick-sandbox            # Boot any OCI image
pip install 'quick-sandbox[ubuntu]'  # Or include a pre-built image
```

To use your system QEMU instead of the bundled binary (automatically installs `quicksand-net` on supported platforms):

```bash
pip install quicksand-core quicksand-kernel
```

For `quicksand-core` alone (no bundled QEMU or kernel; still installs `quicksand-net` on supported platforms):

```bash
pip install quicksand-core
```

## Usage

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

- **Zero-Docker OCI booting**: Pulls OCI images over HTTPS, merges layers in Python, and builds an ext4 rootfs via `quicksand-kernel`
- **PyPI image packages (`pypi://`)**: Boot installed or cached image wheels, or download them on demand
- **Pull policies**: `PullPolicy.Missing` (default) prefers local builds and cached images under `QUICKSAND_HOME` (default `~/.quicksand`). Pass `pull=PullPolicy.Always` to check the remote source or `pull=PullPolicy.Never` to require a local copy
- **Real VM isolation**: Hypervisor-level isolation on Linux (KVM), macOS (HVF), and Windows (WHPX)
- **Streaming commands**: Incremental stdin/stdout with backpressure, EOF, and cancellation, plus direct argv execution for shell-less/distroless images
- **Guest users**: Create and delete OS accounts inside one VM and run commands per user
- **Save and checkpoint**: Resume a named disk save with `Sandbox.load("my-env")` or a directory with `Sandbox.load("./my-env")`. Use checkpoints to revert a running VM
- **File sharing**: Mount host directories at boot or at runtime. Host paths must not overlap `QUICKSAND_HOME`, even for read-only mounts
- **Networking**: Default-deny firewall (`NetworkPolicy`), live rule updates, and bidirectional port forwarding
- **Performance optimizations**: `io_uring` disk AIO on Linux and IOThreads across all platforms

## License

MIT
