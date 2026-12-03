---
layout: home

hero:
  name: Quicksand
  # text: Full Linux VMs from Python
  tagline: <span>Quicksand lets you boot any OCI or Docker container image in a real hardware-isolated <a href="https://www.qemu.org">QEMU</a> Linux VM on macOS, Windows, or Linux. Installed directly from PyPI — no Docker daemon, no root, no system dependencies.</span>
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
  - title: 📦 Run Any Container Image in a Real VM
    details: Pull and boot any container image from Docker Hub, GHCR, or any OCI registry — even distroless or scratch images — with no Docker daemon and no root (~0.6s warm).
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

## Example: Boot Any Container Image in a Real VM

Install directly from PyPI with bundled QEMU and the shared Linux kernel (`quicksand-kernel`) — no Docker daemon and no root privileges required:

```bash
pip install 'quick-sandbox[qemu,kernel]'
```

Boot any container image from Docker Hub, GHCR, MCR, or ECR in a real hardware-isolated Linux VM (~1.8s cold, ~0.6s warm):

```python
import asyncio
from quicksand import Sandbox, Mount

async def main():
    # Pulls python:3.12-slim over HTTPS and boots it as an isolated Linux VM
    async with Sandbox(
        image="docker://python:3.12-slim",
        mounts=[Mount(".", "/mnt/workspace")],  # Share your project into the VM
    ) as sb:
        result = await sb.execute("python3 --version && ls /mnt/workspace")
        print(result.stdout)
    # VM is gone — nothing left on the host

asyncio.run(main())
```

Prefer an offline pre-built base image instead? Install `quick-sandbox[qemu,alpine]` (~8 MB) or `quick-sandbox[qemu,ubuntu]` (~48 MB) and pass `image="alpine"` or `image="ubuntu"`.

That's it. No Docker daemon, no root, no cloud account. Just a normal user process with hypervisor-level isolation.
