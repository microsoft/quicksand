# Quicksand

[![PyPI](https://img.shields.io/pypi/v/quick-sandbox)](https://pypi.org/project/quick-sandbox/)
[![Changelog](https://img.shields.io/github/v/release/microsoft/quicksand?label=changelog&logo=github)](https://github.com/microsoft/quicksand/blob/main/CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-quicksand-blue)](https://microsoft.github.io/quicksand/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Quicksand](docs/banner-light.png)

**Quicksand is Linux on wheels.** Python wheels, that is: `pip install 'quick-sandbox[qemu,alpine]'` gives you a real Linux VM on macOS, Windows, or Linux with a friendly, async Python API. No Docker or root privileges required.

Built for sandboxing AI agents, Quicksand lets you launch, control, and snapshot pre-built Alpine and Ubuntu [QEMU](https://www.qemu.org) VMs across x86_64 and ARM64.

## 🤝 Notable Projects

- **[external-sandbox](https://github.com/prime-radiant-inc/external-sandbox):** Tools for running coding agents against external sandboxes.
- **[MagenticLite](https://github.com/microsoft/magentic-ui):** An experimental agent that works across the browser and local file system.

## 🚀 Recent Releases

- **quick-sandbox v0.13.0 / quicksand-core v0.14.0** (2026-10-14)
  - 🔁 **Bidirectional port forwarding:** `Forward(Host(...), Guest(...))` lets guests reach services on the host, such as proxies, databases, and APIs.
- **quick-sandbox v0.12.0 / quicksand-core v0.13.0** (2026-09-14)
  - 👥 **Guest OS users:** `create_user()` and `execute(user=...)` run commands as separate accounts with their own home directories.
  - 📥 **Streaming stdin:** `execute(stdin=...)` streams input to commands while output streams back.

See the [changelog](CHANGELOG.md) for details.

## Installation

```bash
pip install 'quick-sandbox[qemu,alpine]'
```

Or install the core package and add QEMU/images separately:

```bash
pip install quick-sandbox
quicksand install qemu alpine
```

## Usage

### Hello, World!

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="ubuntu") as sb:
        result = await sb.execute("echo 'Hello from the sandbox!'")
        print(result.stdout)

asyncio.run(main())
```

### Run commands

```python
result = await sb.execute("apt update && apt install -y python3")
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

### Bring your own Docker image

Turn any Docker image or Dockerfile into a sandbox image. This needs Docker and the `dev` extra (`pip install 'quick-sandbox[dev]'`). Images are stored under `~/.quicksand/images/<name>/`.

```bash
quicksand dev build-image python:3.12 --name py312      # from a Docker tag
quicksand dev build-image ./Dockerfile --name my-tool   # from a Dockerfile with any FROM
```

Then launch it by name like any other image. Saves, checkpoints, mounts, and port forwards all work.

```python
async with Sandbox(image="py312", memory="2G") as sb:
    result = await sb.execute("python --version")
```

By default, when `quicksand-kernel` is installed (included in the `dev` extra), the container filesystem is stored unmodified and booted with quicksand's own kernel and init, so any image works — including distroless and scratch. Mounts, disk growth, and saves work with no tooling in the guest because the agent performs them directly, and the image's `ENV` and `WORKDIR` apply to `execute()` (the full Docker metadata is also available on `sb.image_config`). Images without a shell run commands through the list form:

```python
async with Sandbox(image="tiny") as sb:   # built from gcr.io/distroless/python3-debian12
    result = await sb.execute(["/usr/bin/python3", "-c", "print('hi')"])
```

Re-running `build-image` is a no-op until the source image changes, and `--rebuild` forces a fresh pull. Pass `--provision` to instead install a kernel, init system, and agent into the image, which works for Alpine and Debian-family images and gives the guest a `quicksand` user with sudo.

### Configuration

Here are all of the Sandbox configuration options:

```python
Sandbox(
    # Image or save name to boot
    image="ubuntu",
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

| Image | Type | Wheel size | Install command | What is it |
|-------|------|-----------|-----------------|------------|
| `ubuntu` | Base | ~309-357 MB | `quicksand install ubuntu` | Ubuntu 24.04 headless |
| `alpine` | Base | ~82-85 MB | `quicksand install alpine` | Alpine 3.23 headless (faster boot) |
| `ubuntu-desktop` | Overlay (`ubuntu`) | ~273-281 MB | `quicksand install ubuntu-desktop` | Ubuntu 24.04 + Xfce4 + Firefox |
| `alpine-desktop` | Overlay (`alpine`) | ~346-363 MB | `quicksand install alpine-desktop` | Alpine 3.23 + Xfce4 + Chromium |
| `quicksand-agent` | Overlay (`ubuntu`) | ~306-335 MB | `quicksand install quicksand-agent` | Ubuntu + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| `quicksand-cua` | Overlay (`quicksand-agent`) | ~489-500 MB | `quicksand install quicksand-cua` | Agent Sandbox + Xvfb, x11vnc, noVNC, Playwright, Chromium |

Sizes are approximate full image-wheel downloads for the September 14, 2026 releases
and vary by architecture. Overlay sizes exclude their base images.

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
| [Creating Images](docs/contributor-guide/01-creating-images.md) | Build a new base or overlay image package |
| [Extending the Sandbox](docs/contributor-guide/02-extending-the-sandbox.md) | Add a method, OS, architecture, or QEMU flag |
| [Testing](docs/contributor-guide/03-testing.md) | Run or write tests |
| [Releasing](docs/contributor-guide/04-releasing.md) | Cut a release |

Full guides: [User Guide](docs/user-guide/) | [Under the Hood](docs/under-the-hood/) | [Contributor Guide](docs/contributor-guide/)
