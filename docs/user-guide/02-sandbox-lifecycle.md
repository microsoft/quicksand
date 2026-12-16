# Sandbox Lifecycle

*See [Under the Hood: Sandbox Lifecycle](../under-the-hood/02-sandbox-lifecycle.md) for how these fields translate to QEMU flags.*

## Quick start

```python
from quicksand import Forward, Guest, Host, Mount, NetworkPolicy, Sandbox, UbuntuSandbox

async with UbuntuSandbox() as sb:
    result = await sb.execute("uname -a")
    print(result.stdout)
# VM is automatically stopped and cleaned up here
```

The `async with` pattern handles `start()` and `stop()` for you. With hardware acceleration, warm boots typically take ~0.4–0.9s and the VM is fully isolated from the host.

## Configuration

All configuration is passed as keyword arguments to `Sandbox(...)`:

```python
sb = Sandbox(
    image="python:3.12-slim",    # OCI ref, pypi:// package, image name, or save name
    arch=None,                   # Guest architecture: "amd64" or "arm64" (default: host)
    memory="2G",                 # RAM (default: "512M")
    cpus=4,                      # CPU cores (default: 1)
    enable_display=True,         # Enable GUI for screenshots/input (default: False)
    network=NetworkPolicy.public(),  # NetworkPolicy preset/rules, or False for no NIC (default: deny_all)
    port_forwards=[              # Either direction, one list
        Forward(Host(8080), Guest(80)),    # guest:80 reachable at host:8080
        Forward(Guest(3128), Host(3128)),  # host:3128 reachable at 10.0.2.101:3128
    ],
    mounts=[                     # Share host directories into the VM
        Mount("/host/code", "/mnt/code"),
    ],
    disk_size="10G",             # Expand disk (default: image size)
    accel="auto",                # Hardware acceleration (default: auto-detect)
    boot_timeout=120.0,          # Boot timeout in seconds (omit for platform defaults)
    extra_qemu_args=[],          # Escape hatch for advanced QEMU flags
    save=None,                   # Auto-save VM state under this name on stop
    workspace=None,              # Auto-save parent (default: .quicksand/sandboxes/)
)
```

Most fields have sensible defaults. The minimal call is `Sandbox(image="alpine:3.23")` or `UbuntuSandbox()`.

`image` accepts any of:
- An OCI reference (`"python:3.12-slim"`, `"ghcr.io/org/app:v1"`, `"ubuntu:24.04"`, or explicit `"oci://..."`), pulled without Docker
- A PyPI image package (`"pypi://quicksand-alpine"`, optionally pinned with `==0.11.1`)
- A local built image name (`quicksand dev build-image ... --name my-app`)
- A saved sandbox name or path (e.g. `"my-env"`)

## Start modes

**Ephemeral** (default). The VM starts fresh and is discarded on stop.

```python
async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apt-get update && apt-get install -y python3")
# python3 is gone — the VM was discarded
```

**Named save.** The VM auto-saves to disk when it stops.

```python
async with UbuntuSandbox(network=NetworkPolicy.public(), save="my-env") as sb:
    await sb.execute("apt-get update && apt-get install -y python3")
# saved to .quicksand/sandboxes/my-env/
```

**From save.** Resume from a previously saved state.

```python
async with Sandbox(image="my-env") as sb:
    result = await sb.execute("python3 --version")
    # Python 3.x — it's still installed
```

**Named + from save.** Load a save and auto-save under a new name.

```python
async with Sandbox(
    image="my-env",
    network=NetworkPolicy.public(),
    save="my-env-v2",
) as sb:
    await sb.execute("apt-get install -y python3-numpy")
# saved to .quicksand/sandboxes/my-env-v2/
```

## Manual lifecycle

If you need finer control than `async with`:

```python
sb = UbuntuSandbox()
await sb.start()

# ... use the sandbox ...

await sb.stop()  # auto-saves if save= was set
```

## Properties

```python
sb.is_running       # bool — is the VM running?
sb.image_config     # ImageConfig | None — container ENV, WORKDIR, ENTRYPOINT, CMD, USER
sb.accelerator      # Accelerator | None — KVM, HVF, WHPX, or TCG after startup
sb.vnc_port         # int | None — VNC port for debugging (if display enabled)
sb.boot_timeout     # float — effective boot timeout in seconds
sb.boot_timing      # BootTiming | None — per-phase boot timing breakdown
sb.qemu_command     # list[str] | None — QEMU command line after startup
sb.mounts           # MountController — list(), mount(), unmount() (await or async with)
sb.port_forwards    # PortForwardsController — list(), add(), remove(), clear()
sb.network          # NetworkController — policy, update(), egress, ingress, events()
sb.active_mounts    # list[MountHandle] — dynamically mounted directories
```

## Progress callback

Track startup progress:

```python
def on_progress(stage: str, current: int, total: int):
    print(f"{stage}: {current}/{total}")

sb = UbuntuSandbox(progress_callback=on_progress)
```
