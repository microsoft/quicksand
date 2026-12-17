# Quicksand

[![PyPI](https://img.shields.io/pypi/v/quick-sandbox)](https://pypi.org/project/quick-sandbox/)
[![Changelog](https://img.shields.io/github/v/release/microsoft/quicksand?label=changelog&logo=github)](https://github.com/microsoft/quicksand/blob/main/CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-quicksand-blue)](https://microsoft.github.io/quicksand/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Quicksand](docs/banner-light.png)

**Run Docker images as Linux VMs with a single Python dependency. No Docker required.**

With `quick-sandbox`, your app or AI agent can boot hardware-isolated VMs on macOS, Windows, and Linux. Your users install your package as usual, without WSL2, root privileges, or a cloud account.

```bash
uv add quick-sandbox  # or: pip install quick-sandbox
```

```python
from quicksand import Sandbox

async with Sandbox(image="python:3.12-slim") as sb:
    result = await sb.execute("python3 --version")
    print(result.stdout)
```

Or use `uvx` (included with `uv`) to run a command without adding Quicksand to a project:

```bash
uvx quick-sandbox run python:3.12-slim python3 -c "print('hello from a VM')"
```

## Why Quicksand?

- **Ship container-backed Python tools with zero host setup:** Pull any Docker or OCI image on demand, or distribute a custom image as a PyPI wheel for offline boot and lockfile pinning. See [Docker & OCI Images](docs/user-guide/docker-images.md).
- **Sandbox AI agents locally with real VMs:** Ship hypervisor isolation directly inside your agent package. Sandboxes start offline by default and support domain allowlists, host-service forwarding, fast checkpoint/revert, multiple Linux users, and optional desktop control. See [Network and Isolation](docs/user-guide/07-network-and-isolation.md), [Save and Rollback](docs/user-guide/05-save-and-rollback.md), and [Desktop Control](docs/user-guide/06-desktop-control.md).

## 🤝 Notable Projects

- **[external-sandbox](https://github.com/prime-radiant-inc/external-sandbox):** Tools for running coding agents against external sandboxes.
- **[MagenticLite](https://github.com/microsoft/magentic-ui):** Human-in-the-loop desktop agent built for small models that automates web research, form filling, and local file workflows.

## Installation

Add `quick-sandbox` to your project to boot any Docker or OCI container image in a real VM:

```bash
uv add quick-sandbox  # or: pip install quick-sandbox
```

Want a base Linux image bundled right inside the wheel for offline first boot? Add the `alpine` or `ubuntu` extra:

```bash
uv add 'quick-sandbox[alpine]'  # AlpineSandbox (~8 MB image bundled in wheel)
uv add 'quick-sandbox[ubuntu]'  # UbuntuSandbox (~48 MB image bundled in wheel)
```

See the [Installation guide](docs/user-guide/01-installation.md) for other pre-built packages, `quicksand pull`, and using system QEMU.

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

Or run a command or interactive shell directly from the terminal with `uvx` (or `quicksand` once installed):

```bash
uvx quick-sandbox run python:3.12-slim python3 --version
uvx quick-sandbox run -v .:/work -w /work -e MODE=ci python:3.12-slim python3 -m unittest
uvx quick-sandbox run alpine:3.23
```

The default [pull policy](docs/user-guide/docker-images.md#pull-policies) (`--pull=missing`) checks Quicksand's local builds and cache under `QUICKSAND_HOME` (default `~/.quicksand`), not the working directory. Before the image, pass `--pull=always` to check the remote source or `--pull=never` to require a local copy.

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

Share host directories into the VM at boot or on the fly. Even read-only mounts must not overlap `QUICKSAND_HOME`. See [mount validation rules](docs/user-guide/04-file-exchange.md#mount-validation-rules).

```python
from quicksand import Mount, UbuntuSandbox

# At boot
async with UbuntuSandbox(
    mounts=[Mount("./workspace", "/mnt/workspace")],
) as sb:
    ...

    # Or dynamically on a running sandbox (persistent or scoped with `async with`)
    async with sb.mounts.mount("/tmp/data", "/mnt/data"):
        await sb.execute("ls /mnt/data")
```

### Configure networking

Sandboxes start with no outbound network access (`NetworkPolicy.deny_all()`). Opt in with a preset or domain/IP rules:

```python
from quicksand import Egress, NetworkPolicy, UbuntuSandbox

# Public internet only (blocks LAN, IMDS, and host loopback)
async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    ...

# Custom domain allowlist
policy = NetworkPolicy(
    Egress.allow("pypi.org", "files.pythonhosted.org", ports=443),
)
async with UbuntuSandbox(network=policy) as sb:
    ...
```

Presets also include `lan()` and `allow_all()`, or pass `network=False` for no virtual NIC; update rules live via `sb.network`.

Forward ports in either direction, even when outbound networking is blocked:

```python
from quicksand import Forward, Guest, Host, UbuntuSandbox

async with UbuntuSandbox(
    port_forwards=[
        Forward(Host(8080), Guest(80)),    # host:8080 -> guest:80
        Forward(Guest(3128), Host(3128)),  # guest:3128 -> host:3128
    ],
) as sb:
    ...
```

See [Network and Isolation](docs/user-guide/07-network-and-isolation.md) for ingress rules, runtime forwards, and CLI flags.

### Multiple Linux users

Give multiple agents independent Linux user accounts in a single sandbox VM.

```python
from quicksand import UbuntuSandbox

async with UbuntuSandbox() as sb:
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

Named saves live in `$QUICKSAND_HOME/sandboxes/`. Resume them with `Sandbox.load()` on a machine with the same backing image. A bare `image=` name selects an image, never a save.

```python
from quicksand import NetworkPolicy, Sandbox, UbuntuSandbox

async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apt-get update && apt-get install -y python3-numpy")
    await sb.save("my-env")  # VM keeps running

# Load later
async with Sandbox.load("my-env") as sb:
    await sb.execute("python3 -c 'import numpy; print(numpy.__version__)'")
```

For a [save at an explicit path](docs/user-guide/05-save-and-rollback.md), use `Sandbox.load("./my-env")`, `Sandbox(image="./my-env")`, or `quicksand run ./my-env`.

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
from quicksand import Forward, Guest, Host, Mount, NetworkPolicy, PullPolicy, Sandbox

Sandbox(
    # OCI ref, pypi:// package, local build name, or explicit image/save path
    image="python:3.12-slim",
    # Use PullPolicy.Always to check the source or PullPolicy.Never to disable pulls
    pull=PullPolicy.Missing,
    # Guest RAM (default: "512M")
    memory="2G",
    # Virtual CPU cores (default: 1)
    cpus=4,
    # Host directories shared into the VM at boot
    mounts=[Mount("/host", "/guest")],
    # NetworkPolicy preset/rules, or False for no NIC (default: deny_all)
    network=NetworkPolicy.public(),
    # Forward ports (TCP/UDP host->guest, TCP guest->host)
    port_forwards=[Forward(Host(8080), Guest(80)), Forward(Guest(3128), Host(3128))],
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
| `quick-sandbox[alpine]` | `AlpineSandbox` | Bundled in wheel (~8 MB) | Alpine 3.23 headless (fastest boot, no download) |
| `quick-sandbox[ubuntu]` | `UbuntuSandbox` | Bundled in wheel (~48 MB) | Ubuntu 24.04 headless (no download) |
| `quick-sandbox[alpine-desktop]` | `AlpineDesktopSandbox` | `ghcr.io/microsoft/quicksand/alpine-desktop` | Alpine 3.23 + Xfce4 + Chromium |
| `quick-sandbox[ubuntu-desktop]` | `UbuntuDesktopSandbox` | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Ubuntu 24.04 + Xfce4 + Firefox ESR |
| `quick-sandbox[agent]` | `AgentSandbox` | `ghcr.io/microsoft/quicksand/agent` | Ubuntu 24.04 + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| `quick-sandbox[cua]` | `CuaSandbox` | `ghcr.io/microsoft/quicksand/cua` | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium |

All images share `quicksand-kernel` at boot. `quicksand-alpine` and `quicksand-ubuntu` bundle their disk images directly in PyPI wheels; the four larger packages wrap multi-arch GHCR OCI images (see [OCI Images](docs/packages/oci-images.md)).

## 🚀 Recent Releases

- **quick-sandbox v0.16.0 / quicksand-core v0.17.0 / quicksand-net v0.1.0** (2026-12-07)
  - 🛡️ **Network firewall policies:** Control which domains, IPs, and ports a sandbox can reach with `NetworkPolicy` presets (`deny_all()`, `public()`, `lan()`) or custom `Egress`/`Ingress` rules, and update rules, mounts, or port forwards live on running sandboxes.
- **quick-sandbox v0.14.0 / quicksand-core v0.15.0 / quicksand-kernel v0.1.0** (2026-12-03)
  - 📦 **Dockerless OCI images:** Pull and boot container images directly from Docker Hub, GHCR, or any OCI registry via `Sandbox(image="docker://...")`, without Docker even installed.
  - 🪶 **Smaller, unified images:** All shipped images now share `quicksand-kernel`, shrinking Alpine to ~8 MB and Ubuntu to ~48 MB (now published directly on PyPI).
- **quick-sandbox v0.13.0 / quicksand-core v0.14.0** (2026-10-14)
  - 🔁 **Bidirectional port forwarding:** `Forward(Guest(...), Host(...))` lets guests reach services on the host, such as proxies, databases, and APIs.
- **quick-sandbox v0.12.0 / quicksand-core v0.13.0** (2026-09-14)
  - 👥 **Guest OS users:** `create_user()` and `execute(user=...)` run commands as separate accounts with their own home directories.
  - 📥 **Streaming stdin:** `execute(stdin=...)` streams input to commands while output streams back.

See the [changelog](CHANGELOG.md) for details.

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
| Sandboxing an AI Agent | [Host-side agent loop with OpenAI Responses API](https://microsoft.github.io/quicksand/user-guide/09-sandboxing-an-agent.html) | — |

### Contributing

| Guide | When to use |
|-------|------------|
| [Creating Images](docs/contributor-guide/01-creating-images.md) | Build a new image package |
| [Extending the Sandbox](docs/contributor-guide/02-extending-the-sandbox.md) | Add a method, OS, architecture, or QEMU flag |
| [Testing](docs/contributor-guide/03-testing.md) | Run or write tests |
| [Releasing](docs/contributor-guide/04-releasing.md) | Cut a release |

Full guides: [User Guide](docs/user-guide/) | [Under the Hood](docs/under-the-hood/) | [Contributor Guide](docs/contributor-guide/)
