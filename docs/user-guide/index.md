# Quicksand: User Guide

Quicksand lets you run any Docker or OCI container image from Python without requiring Docker on your users' machines. Add `quick-sandbox` as a Python dependency and your app or AI agent can boot hardware-isolated Linux VMs on macOS, Windows, and Linux. Your users install your package like any other Python tool, with no Docker daemon, WSL2, root privileges, or cloud account to set up.

## Why Quicksand?

- **Ship container-backed Python tools with zero host setup.** Pull any Docker or OCI image on demand, or package a custom image as a PyPI wheel for offline boot and lockfile pinning.
- **Sandbox AI agents locally with real VMs.** Ship hypervisor isolation directly inside your agent package, with default-deny networking, domain allowlists, host-service forwarding, checkpoint/revert, multiple Linux users, and optional desktop control.

## Key capabilities

- **Run any container image.** Boot unmodified Docker or OCI images, even distroless, with no Docker daemon or root privileges.
- **Run commands.** Execute shell or direct argv commands and get stdout/stderr/exit code.
- **Share files.** Mount host directories into the VM, at boot or on the fly.
- **Save and rollback.** Checkpoint before risky operations, revert on failure, save progress to disk.
- **Control a desktop.** Take screenshots, type text, click buttons, move the mouse.
- **Network isolation.** The VM is isolated by default, with opt-in internet access and bidirectional port forwarding.

Everything starts from a `Sandbox`:

```python
from quicksand import Sandbox

# Boot any OCI container image directly
async with Sandbox(image="python:3.12-slim") as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)
```

Or use one of Quicksand's pre-built sandbox packages (`AlpineSandbox()`, `UbuntuSandbox()`, `UbuntuDesktopSandbox()`, `AgentSandbox()`, `CuaSandbox()`). With hardware acceleration, warm boots take ~0.4–0.9s. When the `async with` block exits, the VM is gone.

Start with [Installation](01-installation.md), jump into [Docker & OCI Images](docker-images.md), or see a full tool-calling agent in [Sandboxing an AI Agent](09-sandboxing-an-agent.md). For the QEMU machinery underneath, see [Under the Hood](../under-the-hood/).
