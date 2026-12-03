# Quicksand

[![PyPI](https://img.shields.io/pypi/v/quick-sandbox)](https://pypi.org/project/quick-sandbox/)
[![Changelog](https://img.shields.io/github/v/release/microsoft/quicksand?label=changelog&logo=github)](https://github.com/microsoft/quicksand/blob/main/CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-quicksand-blue)](https://microsoft.github.io/quicksand/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Quicksand](docs/banner-light.png)

**Quicksand is Linux on wheels.** Python wheels, that is: `pip install 'quick-sandbox[qemu,kernel]'` lets you boot **any Docker or OCI container image as a real Linux VM** on macOS, Windows, or Linux with an async Python API — no Docker daemon, no root privileges, and no cloud required.

Built for sandboxing AI agents, Quicksand runs unmodified `docker://` OCI images (even distroless and `scratch`), portable `.qsi` archives, and lightweight pre-built Alpine and Ubuntu [QEMU](https://www.qemu.org) VMs across x86_64 and ARM64.

## 🤝 Notable Projects

- **[external-sandbox](https://github.com/prime-radiant-inc/external-sandbox):** Tools for running coding agents against external sandboxes.
- **[MagenticLite](https://github.com/microsoft/magentic-ui):** An experimental agent that works across the browser and local file system.

## 🚀 Recent Highlights

- **Zero-Docker `docker://` OCI booting:** Pull and boot any OCI image from Docker Hub, GHCR, MCR, or ECR directly (`Sandbox(image="docker://python:3.12-slim")`, `quicksand run docker://alpine:3.23`) without Docker installed (~0.6s warm boot, ~1.8s cold).
- **Shared `quicksand-kernel` & pristine images:** All shipped images (`alpine` ~8 MB, `ubuntu` ~48 MB) and custom container images boot unmodified via the shared ~15 MB `quicksand-kernel` — no per-image kernel, init system, or shell required.
- **Portable `.qsi` archives:** Bundle any custom Dockerfile or local image into a single `.qsi` file (`quicksand dev build-image ./Dockerfile -o app.qsi`) and boot it anywhere with `Sandbox(image="./app.qsi")`.
- **quick-sandbox v0.13.0 / quicksand-core v0.14.0** (2026-10-14)
  - 🔁 **Bidirectional port forwarding:** `Forward(Guest(...), Host(...))` lets guests reach services on the host, such as proxies, databases, and APIs.
- **quick-sandbox v0.12.0 / quicksand-core v0.13.0** (2026-09-14)
  - 👥 **Guest OS users:** `create_user()` and `execute(user=...)` run commands as separate accounts with their own home directories.
  - 📥 **Streaming stdin:** `execute(stdin=...)` streams input to commands while output streams back.

See the [changelog](CHANGELOG.md) for details.

## Installation

Boot any `docker://` OCI image with zero Docker installed:

```bash
pip install 'quick-sandbox[qemu,kernel]'
```

Or include a pre-built offline base image (`alpine` ~8 MB or `ubuntu` ~48 MB — both pull `quicksand-kernel` automatically):

```bash
pip install 'quick-sandbox[qemu,alpine]'
```

You can also install the core package and add components with the CLI:

```bash
pip install quick-sandbox
quicksand install qemu kernel    # or: quicksand install qemu alpine
```

## Usage

### Boot any Docker / OCI image — no Docker required

Pull any OCI image directly over HTTPS from Docker Hub, GHCR, MCR, or ECR and boot it as an isolated Linux VM (~0.6s warm, ~1.8s cold for `python:3.12-slim`):

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="docker://python:3.12-slim") as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```

Or open an interactive shell from the terminal:

```bash
quicksand run docker://alpine:3.23
```

Because `quicksand-kernel` provides the kernel, `quicksand-init`, and static guest agent outside the root disk, unmodified container filesystems boot as-is — including minimal, distroless, and `scratch` images with no `/bin/sh`. Pass a list of arguments to `execute()` to run binaries directly, and read container metadata (`ENV`, `WORKDIR`) from `sb.image_config`:

```python
async with Sandbox(image="docker://gcr.io/distroless/python3-debian12") as sb:
    result = await sb.execute(["/usr/bin/python3", "-c", "print('hi')"])
    print(result.stdout)
```

Mounts, disk resizing, snapshots, saves, and networking all work natively through the guest agent.

### Custom Dockerfiles and portable `.qsi` archives

To build a custom `Dockerfile` (or export a local Docker image), install the `dev` extra (`pip install 'quick-sandbox[dev]'`):

```bash
# Build into a local named image (~/.quicksand/images/<name>/)
quicksand dev build-image ./Dockerfile --name my-tool

# Or build/export a portable single-file .qsi archive
quicksand dev build-image ./Dockerfile -o app.qsi
quicksand dev export-image my-tool -o app.qsi
```

Boot local images by name or `.qsi` archives by path:

```python
async with Sandbox(image="my-tool", memory="2G") as sb:
    result = await sb.execute("python3 --version")

async with Sandbox(image="./app.qsi") as sb:
    result = await sb.execute("uname -a")
```

See the [Docker & OCI Images guide](docs/user-guide/docker-images.md) for registry auth, digest pinning, caching, and `quicksand dev scaffold`.

### Pre-built images & running commands

Pre-built images (`alpine`, `ubuntu`, desktops, `agent`, `cua`) work completely offline once installed:

```python
async with Sandbox(image="ubuntu", network_mode=NetworkMode.FULL) as sb:
    result = await sb.execute("apt-get update && apt-get install -y python3")
    print(result.stdout, result.exit_code)
```

### Mount host directories

Share host directories into the VM at boot or on the fly.

```python
# At boot
async with Sandbox(
    image="ubuntu",
    mounts=[Mount("./workspace", "/mnt/workspace")],
) as sb:
    ...

# Or dynamically on a running sandbox
handle = await sb.mount("/tmp/data", "/mnt/data")
await sb.execute("ls /mnt/data")
await sb.unmount(handle)
```

### Configure networking

Sandboxes are network-isolated by default. Opt in to internet access with `NetworkMode.FULL`. Port forwards work in either direction: `Forward(Host(...), Guest(...))` exposes a guest port on the host, and `Forward(Guest(...), Host(...))` exposes a host service inside the guest, even when the sandbox is otherwise offline.

```python
async with Sandbox(
    image="ubuntu",
    network_mode=NetworkMode.FULL,
    port_forwards=[
        Forward(Host(8080), Guest(80)),    # host:8080 -> guest:80
        Forward(Guest(3128), Host(8080)),  # guest 10.0.2.101:3128 -> host:8080
    ],
) as sb:
    ...
```

### Multiple Linux users

Give multiple agents independent Linux user accounts in a single sandbox VM.

```python
async with Sandbox(image="ubuntu") as sb:
    alice = await sb.create_user("alice")
    bob = await sb.create_user("bob")

    await alice.execute("cat > hello.txt", stdin="Hello from Alice!\n")
    await bob.execute("cat > hello.txt", stdin="Hello from Bob!\n")

    for user in (alice, bob):
        result = await user.execute("whoami && pwd && cat hello.txt")
        print(result.stdout)
        await sb.delete_user(user.name)
```

### Save and load

Save the VM's disk state to a directory. Load it later, even on a different machine.

```python
await sb.execute("pip install numpy pandas")
await sb.save("my-env")  # VM keeps running

# Load later
async with Sandbox(image="my-env") as sb:
    await sb.execute("python3 -c 'import numpy; print(numpy.__version__)'")
```


### Checkpoint and revert

Capture the full VM state and roll back if something goes wrong.

```python
await sb.checkpoint("before-experiment")
await sb.execute("apt install -y something-risky")
await sb.revert("before-experiment")  # the VM snaps back to the checkpoint
```

### Control a desktop

Desktop images provide a full Xfce4 graphical environment with a browser. Install one with `quicksand install ubuntu-desktop` or `quicksand install alpine-desktop`.

```python
async with Sandbox(image="ubuntu-desktop", enable_display=True) as sb:
    await sb.screenshot("screen.png")
    await sb.type_text("hello world")
    await sb.press_key(Key.RET)
    await sb.mouse_move(500, 300)
    await sb.mouse_click("left")
```

### Configuration

Here are the main `Sandbox` configuration options:

```python
Sandbox(
    # docker:// OCI ref, .qsi path, local/packaged image name, or save name
    image="docker://python:3.12-slim",
    # Guest RAM (default: "512M")
    memory="2G",
    # Virtual CPU cores (default: 1)
    cpus=4,
    # Host directories shared into the VM at boot
    mounts=[Mount("/host", "/guest")],
    # NONE, MOUNTS_ONLY (default), or FULL internet access
    network_mode=NetworkMode.FULL,
    # Forward TCP ports in either direction (host -> guest, guest -> host)
    port_forwards=[Forward(Host(8080), Guest(80)), Forward(Guest(3128), Host(8080))],
    # Expand the guest filesystem on boot
    disk_size="10G",
    # Attach virtual GPU, keyboard, and mouse for screenshot/type_text/mouse control
    enable_display=True,
    # Auto-save VM state on stop
    save="my-save-name",
)
```

## Available images

In addition to any `docker://` OCI registry image or `.qsi` archive, Quicksand ships pre-built standalone pristine rootfs packages that all share the ~15 MB `quicksand-kernel` package at boot:

| Image | Install command | Approx. wheel size | What is it |
|-------|-----------------|--------------------|------------|
| `alpine` | `quicksand install alpine` | ~8 MB (PyPI) | Alpine 3.23 headless (fastest boot) |
| `ubuntu` | `quicksand install ubuntu` | ~48 MB (PyPI) | Ubuntu 24.04 headless |
| `alpine-desktop` | `quicksand install alpine-desktop` | ~330 MB | Alpine 3.23 + Xfce4 + Chromium |
| `ubuntu-desktop` | `quicksand install ubuntu-desktop` | >100 MB | Ubuntu 24.04 + Xfce4 + Firefox ESR |
| `quicksand-agent` | `quicksand install agent` | >100 MB | Ubuntu 24.04 + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| `quicksand-cua` | `quicksand install cua` | >100 MB | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium |

`quicksand-alpine`, `quicksand-ubuntu`, and `quicksand-kernel` are well under PyPI's 100 MB wheel limit and install directly from PyPI. Larger desktop, agent, and CUA wheels (>100 MB) are hosted on GitHub Releases and downloaded automatically via `quicksand install` or on first use.

## Building from source

```bash
git clone https://github.com/microsoft/quicksand.git
cd quicksand
uv sync
uv run uvr build --all-packages
```

## Documentation

| Topic | Guide | Under the Hood |
|-------|-------|----------------|
| Installation | [Installing packages](docs/user-guide/01-installation.md) | [QEMU binaries, kernels, qcow2 disks](docs/under-the-hood/01-installation.md) |
| Docker & OCI Images | [Zero-Docker `docker://`, Dockerfiles, `.qsi`](docs/user-guide/docker-images.md) | [OCI pull, `quicksand.mkfs=1`, `.qsi` cache](docs/under-the-hood/docker-images.md) |
| Sandbox Lifecycle | [Creating and configuring sandboxes](docs/user-guide/02-sandbox-lifecycle.md) | [`-m`, `-smp`, `-accel`, machine types](docs/under-the-hood/02-sandbox-lifecycle.md) |
| Running Commands | [`execute()`, streaming, exit codes](docs/user-guide/03-running-commands.md) | [Kernel boot, agent tokens, `hostfwd`](docs/under-the-hood/03-running-commands.md) |
| File Exchange | [Mounts, hot-mounts, getting data in/out](docs/user-guide/04-file-exchange.md) | [CIFS via `guestfwd`, 9p via `-fsdev`](docs/under-the-hood/04-file-exchange.md) |
| Save and Rollback | [Checkpoints, reverts, persistent saves](docs/user-guide/05-save-and-rollback.md) | [qcow2 overlays, `savevm`, `blockdev-snapshot-sync`](docs/under-the-hood/05-save-and-rollback.md) |
| Desktop Control | [Screenshots, keyboard, mouse](docs/user-guide/06-desktop-control.md) | [VNC, GPU, USB tablet, QMP input injection](docs/under-the-hood/06-desktop-control.md) |
| Network and Isolation | [Network modes, port forwarding](docs/user-guide/07-network-and-isolation.md) | [SLIRP NAT, `restrict=on`, `guestfwd`](docs/under-the-hood/07-network-and-isolation.md) |
| Performance | [What makes it fast](docs/user-guide/08-performance.md) | [`io_uring`, IOThreads, TCG vs KVM](docs/under-the-hood/08-performance.md) |

### Contributing

| Guide | When to use |
|-------|------------|
| [Creating Images](docs/contributor-guide/01-creating-images.md) | Build a new image package |
| [Extending the Sandbox](docs/contributor-guide/02-extending-the-sandbox.md) | Add a method, OS, architecture, or QEMU flag |
| [Testing](docs/contributor-guide/03-testing.md) | Run or write tests |
| [Releasing](docs/contributor-guide/04-releasing.md) | Cut a release |

Full guides: [User Guide](docs/user-guide/) | [Under the Hood](docs/under-the-hood/) | [Contributor Guide](docs/contributor-guide/)
