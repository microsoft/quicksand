# Quicksand

Run Docker images as Linux VMs with a single Python dependency. No Docker required.

Install `quick-sandbox` from PyPI to boot Docker or OCI images on macOS, Windows, or Linux without root privileges. Lightweight pre-built Alpine and Ubuntu images are also available.

## Quick Start

**1. Install quicksand from PyPI (bundled QEMU and `quicksand-kernel` are included by default)**

```bash
pip install quick-sandbox
```

**2. Boot any container image in Python (no Docker daemon or root privileges needed)**

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="python:3.12-slim") as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```

To run a command from the terminal without installing Quicksand into your project, use `uvx`:

```bash
uvx quick-sandbox run python:3.12-slim python3 --version
```

After installation, `quick-sandbox` and `quicksand` invoke the same [CLI](../user-guide/docker-images.md#running-from-the-terminal-with-uvx).

By default, `Sandbox` and `quicksand run` use matching local builds and cached images before pulling. See [pull policies](../user-guide/docker-images.md#pull-policies) to refresh an image or require a local copy.

Or install an offline pre-built base image (`quick-sandbox[alpine]` ~8 MB, or `quick-sandbox[ubuntu]` ~48 MB):

```python
import asyncio
from quicksand import Mount, NetworkPolicy, Sandbox, UbuntuSandbox

async def main():
    async with UbuntuSandbox(
        mounts=[Mount("./workspace", "/mnt/workspace")],
        network=NetworkPolicy.public(),  # Public internet access
    ) as sb:
        await sb.execute("apt-get update && apt-get install -y python3")
        await sb.execute("python3 /mnt/workspace/script.py")
        await sb.save("my-save")  # Save disk state, VM keeps running

    async with Sandbox.load("my-save") as sb:
        print((await sb.execute("python3 --version")).stdout)

asyncio.run(main())
```

Quicksand keeps [named saves](../user-guide/05-save-and-rollback.md) under `$QUICKSAND_HOME/sandboxes/`. [Host mounts](../user-guide/04-file-exchange.md#mount-validation-rules) must not overlap `QUICKSAND_HOME` (default `~/.quicksand`).

For implementation details, see [Under the Hood](../under-the-hood/).

## How It Works

```mermaid
graph LR
    subgraph Host["Host"]
        HostFiles["Host Files"]
        subgraph Process["Python Process"]
            Code["Your Code"]
            subgraph SB["quicksand.Sandbox"]
                AgentClient["Virtio-serial / HTTP Client"]
                FileSync["FileSync (SMB/CIFS)"]
            end
        end
        subgraph QEMU["QEMU Process (bundled)"]
            subgraph Accel["KVM / HVF / WHPX (host)"]
                subgraph VM["Linux VM (quicksand-kernel)"]
                    Agent["quicksand-guest-agent"]
                    Mount["/mnt/data"]
                end
            end
        end
    end

    Code <-->|".execute"| SB
    SB -->|launches| QEMU
    AgentClient <-->|commands| Agent
    HostFiles <--> FileSync
    FileSync <-.->|sync| Mount
```

Each sandbox runs in a real virtual machine with hypervisor-level isolation:

| Platform | Accelerator | Machine | File Sharing | Performance |
|----------|-------------|---------|--------------|-------------|
| Linux x86_64 | KVM | q35 | SMB/CIFS or 9p | io_uring + IOThreads |
| Linux ARM64 | KVM | virt | SMB/CIFS or 9p | io_uring + IOThreads |
| macOS | HVF | q35/virt | SMB/CIFS or 9p | IOThreads |
| Windows | WHPX | q35/virt | SMB/CIFS | IOThreads |

Key components:
- **Bundled QEMU**: No system installation required
- **Shared `quicksand-kernel`**: Linux kernel + initramfs (`quicksand-init`, static guest agent, `/sbin/mke2fs`) that boots unmodified OCI container images, local builds, and shipped images
- **Host-side `quicksand-net`**: Default-deny firewall (`NetworkPolicy`), DNS filtering, and bidirectional port forwarding
- **Guest agent**: Length-prefixed JSON-RPC over virtio-serial (with HTTP fallback) for command execution, argv execution, native mounts, and disk resize
- **Disposable overlays**: Base image unchanged, writes go to temp overlay
- **SMB/CIFS & 9p mounts**: Mount host directories at boot or at runtime
- **Platform optimizations**: `io_uring` (~50% lower disk latency on Linux), IOThreads across all platforms

## Requirements

- Python 3.11+
- QEMU and `quicksand-kernel` are bundled on [supported platforms](../user-guide/01-installation.md#requirements). Intel Macs need system QEMU.
- No Docker daemon or root privileges required for running registry images. `quicksand dev build-image` uses Docker to build a Dockerfile or export a local Docker image.
