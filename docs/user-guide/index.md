# Quicksand: User Guide

Quicksand lets you boot any OCI or Docker container image in a real hardware-isolated Linux VM on macOS, Windows, or Linux — installed directly from PyPI, with **no Docker daemon and no root required**. Each sandbox runs its own Linux kernel (`quicksand-kernel`), isolated filesystem, and optionally a full graphical desktop. You can run container workloads, install software, browse the web, run tests, edit files, take screenshots, and drive the mouse and keyboard, all through an async Python API.

The key capabilities:

- **Run any container image in a real VM.** Pull and boot unmodified images from Docker Hub, GHCR, MCR, ECR, or any OCI registry — even distroless or `scratch` images — with no Docker daemon and no root privileges.
- **Run commands.** Execute shell or direct argv commands and get stdout/stderr/exit code.
- **Share files.** Mount host directories into the VM, at boot or on the fly.
- **Save and rollback.** Checkpoint before risky operations, revert on failure, save progress to disk.
- **Control a desktop.** Take screenshots, type text, click buttons, move the mouse.
- **Network isolation.** The VM is isolated by default, with opt-in internet access and bidirectional port forwarding.

Everything starts from a `Sandbox`:

```python
from quicksand import Sandbox

# Boot any OCI container image directly (no Docker daemon or root required)
async with Sandbox(image="docker://python:3.12-slim") as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)
```

Or boot an offline pre-built base image (`image="alpine"` or `image="ubuntu"`). With hardware acceleration, warm boots take ~0.4–0.9s. When the `async with` block exits, the VM is gone.

Start with [Installation](01-installation.md) or jump straight into [Docker & OCI Images](docker-images.md). For the QEMU machinery underneath, see [Under the Hood](../under-the-hood/).
