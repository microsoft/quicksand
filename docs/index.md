---
layout: home

hero:
  name: Quicksand
  # text: Full Linux VMs from Python
  tagline: <span>Run any Docker container from Python, without requiring Docker on your users' machines. Add quick-sandbox as a Python dependency to boot hardware-isolated Linux VMs on macOS, Windows, and Linux with no Docker daemon, WSL2, root privileges, or cloud account to set up.</span>
  actions:
    - theme: brand
      text: Get Started
      link: /user-guide/01-installation
    - theme: alt
      text: Docker & OCI Images
      link: /user-guide/docker-images
    - theme: alt
      text: Go Under the Hood
      link: /under-the-hood/

features:
  - title: 📦 Run Any Container
    details: Boot any Docker or OCI image, even distroless, in a real VM. No Docker daemon, no root privileges.
    link: /user-guide/docker-images
  - title: ⚡ Run Commands
    details: Execute shell or direct argv commands inside a VM and get stdout, stderr, and exit code back.
    link: /user-guide/03-running-commands
  - title: 💾 Save & Rollback
    details: Checkpoint before risky operations and revert on failure. Save progress to disk and resume later.
    link: /user-guide/05-save-and-rollback
  - title: 🖥️ Desktop Control
    details: Take screenshots, type text, click buttons, and move the mouse through a full graphical desktop.
    link: /user-guide/06-desktop-control
  - title: 🔒 Network Isolation
    details: VMs are isolated by default. Opt in to internet access and bidirectional port forwarding when you need it.
    link: /user-guide/07-network-and-isolation
  - title: 📁 File Sharing
    details: Mount host directories into the VM at boot or on the fly. CIFS and 9p protocols supported.
    link: /user-guide/04-file-exchange
---

## Why Quicksand?

- **Ship container-backed Python tools with zero host setup:** Your users install your package like any other Python tool, with no Docker Desktop, daemon, or WSL2 to configure. Pull any Docker or OCI image on demand, or distribute a custom environment as a PyPI wheel for offline boot and lockfile pinning.
- **Sandbox AI agents locally with real VMs:** Ship hypervisor isolation directly inside your agent package. Sandboxes start offline by default and support domain allowlists, host-service forwarding, fast checkpoint/revert, multiple Linux users, and optional desktop control.

## Example: Boot Any Container Image in a Real VM

Add `quick-sandbox` as a Python dependency:

```bash
uv add quick-sandbox  # or: pip install quick-sandbox
```

Boot any container image from Docker Hub, GHCR, MCR, or ECR in a hardware-isolated Linux VM (~1.8s cold, ~0.6s warm):

```python
import asyncio
from quicksand import Sandbox, Mount

async def main():
    # Pulls python:3.12-slim and boots it as an isolated Linux VM
    async with Sandbox(
        image="python:3.12-slim",
        mounts=[Mount(".", "/mnt/workspace")],  # Share your project into the VM
    ) as sb:
        result = await sb.execute("python3 --version && ls /mnt/workspace")
        print(result.stdout)
    # VM is gone. Nothing left on the host.

asyncio.run(main())
```

Prefer an offline pre-built base image instead? Install `quick-sandbox[alpine]` (~8 MB) or `quick-sandbox[ubuntu]` (~48 MB) and use `AlpineSandbox()` or `UbuntuSandbox()` (or `Sandbox(image="pypi://quicksand-alpine")`).

No cloud account or host setup required, just a normal user process with hypervisor-level isolation.
