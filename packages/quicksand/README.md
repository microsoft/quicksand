# Quicksand

[![PyPI](https://img.shields.io/pypi/v/quick-sandbox)](https://pypi.org/project/quick-sandbox/)
[![Changelog](https://img.shields.io/github/v/release/microsoft/quicksand?label=changelog&logo=github)](https://github.com/microsoft/quicksand/blob/main/CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-quicksand-blue)](https://microsoft.github.io/quicksand/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Quicksand](docs/banner-light.png)

**Quicksand gives AI agents hardware-isolated Linux VMs with zero system dependencies.** Install from PyPI on macOS, Windows, or Linux and boot any Docker or OCI container image with no Docker daemon or root privileges required. Control execution, network isolation, host file mounts, and snapshot/restore through a clean async Python API.

## 🤝 Notable Projects

- **[external-sandbox](https://github.com/prime-radiant-inc/external-sandbox):** Tools for running coding agents against external sandboxes.
- **[MagenticLite](https://github.com/microsoft/magentic-ui):** An experimental agent that works across the browser and local file system.

## 🚀 Recent Releases

- **quick-sandbox v0.16.0 / quicksand-core v0.17.0 / quicksand-net v0.1.0** (2026-12-07)
  - 🛡️ **Host-enforced network policy (`quicksand-net`):** Bundled userspace network stack enforcing ordered `Egress`/`Ingress` firewall rules, Fake-IP domain allowlisting, TLS SNI / HTTP Host inspection, and symmetric `sb.network` / `sb.port_forwards` / `sb.mounts` controllers.
  - 📦 **GHCR multi-arch images & `quicksand pull`:** >100 MB images (`alpine-desktop`, `ubuntu-desktop`, `agent`, `cua`) now ship as lightweight packages backed by GHCR OCI images, alongside unambiguous `Sandbox(image=)` resolution, `quicksand pull`, and custom PEP 503 `pypi://` indexes.
- **quick-sandbox v0.14.0 / quicksand-core v0.15.0 / quicksand-kernel v0.1.0** (2026-12-03)
  - 📦 **Dockerless OCI images:** Pull and boot container images directly from Docker Hub, GHCR, or any OCI registry via `Sandbox(image="docker://...")`, without Docker even installed.
  - 🪶 **Smaller, unified images:** All shipped images now share `quicksand-kernel`, shrinking Alpine to ~8 MB and Ubuntu to ~48 MB (now published directly on PyPI).
- **quick-sandbox v0.13.0 / quicksand-core v0.14.0** (2026-10-14)
  - 🔁 **Bidirectional port forwarding:** `Forward(Guest(...), Host(...))` lets guests reach services on the host, such as proxies, databases, and APIs.
- **quick-sandbox v0.12.0 / quicksand-core v0.13.0** (2026-09-14)
  - 👥 **Guest OS users:** `create_user()` and `execute(user=...)` run commands as separate accounts with their own home directories.
  - 📥 **Streaming stdin:** `execute(stdin=...)` streams input to commands while output streams back.

See the [changelog](CHANGELOG.md) for details.

## Installation

Install directly from PyPI to boot any OCI or Docker container image in a real VM. Bundled QEMU and the shared guest kernel are included by default (no Docker daemon and no root privileges required):

```bash
pip install quick-sandbox
```

Or include any of Quicksand's pre-built sandbox packages (`alpine`, `ubuntu`, `alpine-desktop`, `ubuntu-desktop`, `agent`, `cua`, or `all`):

```bash
pip install 'quick-sandbox[alpine]'          # AlpineSandbox (bundled wheel, ~8 MB)
pip install 'quick-sandbox[ubuntu]'          # UbuntuSandbox (bundled wheel, ~48 MB)
pip install 'quick-sandbox[ubuntu-desktop]'  # UbuntuDesktopSandbox (GHCR OCI-backed)
pip install 'quick-sandbox[agent]'           # AgentSandbox (GHCR OCI-backed)
```

Prefer to pre-cache an OCI or PyPI image without installing extras into your Python environment? Use `quicksand pull`:

```bash
quicksand pull python:3.12-slim
quicksand pull pypi://quicksand-alpine
```

Prefer your own system QEMU instead of the bundled binary? Install `quicksand-core` and `quicksand-kernel` directly:

```bash
pip install quicksand-core quicksand-kernel
```

## Usage

### Boot any container image without Docker or root privileges

Boot any container image from Docker Hub, GHCR, or any OCI registry:

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="python:3.12-slim") as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```

Or open an interactive shell from the terminal:

```bash
quicksand run alpine:3.23
```

Distroless and `scratch` images without `/bin/sh` work too by passing an argument list to `execute()`:

```python
async with Sandbox(image="gcr.io/distroless/python3-debian12") as sb:
    result = await sb.execute(["/usr/bin/python3", "-c", "print('hi')"])
    print(result.stdout)
```

Or boot a pre-built image package straight from PyPI:

```python
async with Sandbox(image="pypi://quicksand-alpine") as sb:
    result = await sb.execute("cat /etc/os-release")
```

See the [Docker & OCI Images guide](docs/user-guide/docker-images.md) for custom Dockerfiles, registry auth, and PyPI image packages.

### Pre-built sandbox packages & running commands

Every pre-built environment ships as a `Sandbox` subclass (`AlpineSandbox`, `UbuntuSandbox`, `AlpineDesktopSandbox`, `UbuntuDesktopSandbox`, `AgentSandbox`, `CuaSandbox`) — see [all pre-built packages](docs/user-guide/01-installation.md#pre-built-packages):

```python
from quicksand import NetworkPolicy, UbuntuSandbox

async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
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

# Or dynamically on a running sandbox (persistent or scoped with `async with`)
async with sb.mounts.mount("/tmp/data", "/mnt/data"):
    await sb.execute("ls /mnt/data")
```

### Configure networking

Sandboxes boot with an isolated NIC and `NetworkPolicy.deny_all()` by default (blocking all outbound internet, LAN, and DNS while keeping CIFS mounts, declared `port_forwards`, and live `sb.network` updates working). Use the built-in presets `NetworkPolicy.public()` (public internet only), `NetworkPolicy.lan()` (RFC 1918 / ULA only), or `NetworkPolicy.allow_all()` (public + LAN, still blocking IMDS and host loopback), combine custom ordered `Egress` and `Ingress` firewall rules, or pass `network=False` to disable the VM virtual NIC completely (9p mounts only). Port forwards work in either direction (`port_forwards=` at boot, `sb.port_forwards` at runtime): `Forward(Host(...), Guest(...))` exposes a guest port on the host (TCP or UDP, including ephemeral `Host(0)`), and `Forward(Guest(...), Host(...))` exposes a host service inside the guest, even when the sandbox is otherwise offline.

```python
async with Sandbox(
    image="ubuntu",
    network=NetworkPolicy.public(),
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

Desktop packages provide a full Xfce4 graphical environment with a browser:

```python
from quicksand import UbuntuDesktopSandbox, Key

async with UbuntuDesktopSandbox() as sb:
    await sb.screenshot("screen.png")
    await sb.type_text("hello world")
    await sb.press_key(Key.RET)
    await sb.mouse_move(500, 300)
    await sb.mouse_click("left")
```

Or pass the GHCR image directly to `Sandbox(image="ghcr.io/microsoft/quicksand/ubuntu-desktop", enable_display=True)`.

### Configuration

Here are the main `Sandbox` configuration options:

```python
Sandbox(
    # OCI ref, pypi:// package, local image, or save name
    image="python:3.12-slim",
    # Guest RAM (default: "512M")
    memory="2G",
    # Virtual CPU cores (default: 1)
    cpus=4,
    # Host directories shared into the VM at boot
    mounts=[Mount("/host", "/guest")],
    # NetworkPolicy.deny_all() (default), public(), lan(), allow_all(), custom rules, or False (no NIC)
    network=NetworkPolicy.public(),
    # Forward TCP/UDP ports in either direction (host -> guest, guest -> host)
    port_forwards=[Forward(Host(8080), Guest(80)), Forward(Guest(3128), Host(8080))],
    # Expand the guest filesystem on boot
    disk_size="10G",
    # Attach virtual GPU, keyboard, and mouse for screenshot/type_text/mouse control
    enable_display=True,
    # Auto-save VM state on stop
    save="my-save-name",
)
```

## Available packages

In addition to booting any OCI container image directly with `Sandbox(image=...)`, Quicksand ships six first-class sandbox packages on PyPI. Each exports a pre-configured `Sandbox` subclass:

| Package / extra | Sandbox class | Backing image | What is it |
|-----------------|---------------|---------------|------------|
| `quick-sandbox[alpine]` | `AlpineSandbox` | Bundled in wheel (~8 MB) | Alpine 3.23 headless (fastest boot, offline) |
| `quick-sandbox[ubuntu]` | `UbuntuSandbox` | Bundled in wheel (~48 MB) | Ubuntu 24.04 headless (offline) |
| `quick-sandbox[alpine-desktop]` | `AlpineDesktopSandbox` | `ghcr.io/microsoft/quicksand/alpine-desktop` | Alpine 3.23 + Xfce4 + Chromium |
| `quick-sandbox[ubuntu-desktop]` | `UbuntuDesktopSandbox` | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Ubuntu 24.04 + Xfce4 + Firefox ESR |
| `quick-sandbox[agent]` | `AgentSandbox` | `ghcr.io/microsoft/quicksand/agent` | Ubuntu 24.04 + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| `quick-sandbox[cua]` | `CuaSandbox` | `ghcr.io/microsoft/quicksand/cua` | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium |

All images share the ~15 MB `quicksand-kernel` package at boot. `quicksand-alpine` and `quicksand-ubuntu` fit under PyPI's 100 MB wheel limit and bundle their disk images directly in the wheel for offline first boot; the four larger packages are tiny pure-Python wrappers pinned to their matching multi-arch GHCR OCI image tag (which you can also boot directly via `Sandbox(image="ghcr.io/microsoft/quicksand/<name>")`).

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
| Docker & OCI Images | [Container images, custom Dockerfiles, registry auth](docs/user-guide/docker-images.md) | [OCI pull, ext4 builder VM, image caching](docs/under-the-hood/docker-images.md) |
| Sandbox Lifecycle | [Creating and configuring sandboxes](docs/user-guide/02-sandbox-lifecycle.md) | [`-m`, `-smp`, `-accel`, machine types](docs/under-the-hood/02-sandbox-lifecycle.md) |
| Running Commands | [`execute()`, streaming, exit codes](docs/user-guide/03-running-commands.md) | [Kernel boot, agent tokens, virtio-serial & HTTP fallback](docs/under-the-hood/03-running-commands.md) |
| File Exchange | [Mounts, hot-mounts, getting data in/out](docs/user-guide/04-file-exchange.md) | [CIFS via `quicksand-net`, 9p via `-fsdev`](docs/under-the-hood/04-file-exchange.md) |
| Save and Rollback | [Checkpoints, reverts, persistent saves](docs/user-guide/05-save-and-rollback.md) | [qcow2 overlays, `savevm`, `blockdev-snapshot-sync`](docs/under-the-hood/05-save-and-rollback.md) |
| Desktop Control | [Screenshots, keyboard, mouse](docs/user-guide/06-desktop-control.md) | [VNC, GPU, USB tablet, QMP input injection](docs/under-the-hood/06-desktop-control.md) |
| Network and Isolation | [`NetworkPolicy`, egress/ingress rules, port forwarding](docs/user-guide/07-network-and-isolation.md) | [`quicksand-net` (`-netdev stream`), Fake-IP, SNI/Host inspection](docs/under-the-hood/07-network-and-isolation.md) |
| Performance | [What makes it fast](docs/user-guide/08-performance.md) | [`io_uring`, IOThreads, TCG vs KVM](docs/under-the-hood/08-performance.md) |

### Contributing

| Guide | When to use |
|-------|------------|
| [Creating Images](docs/contributor-guide/01-creating-images.md) | Build a new image package |
| [Extending the Sandbox](docs/contributor-guide/02-extending-the-sandbox.md) | Add a method, OS, architecture, or QEMU flag |
| [Testing](docs/contributor-guide/03-testing.md) | Run or write tests |
| [Releasing](docs/contributor-guide/04-releasing.md) | Cut a release |

Full guides: [User Guide](docs/user-guide/) | [Under the Hood](docs/under-the-hood/) | [Contributor Guide](docs/contributor-guide/)
