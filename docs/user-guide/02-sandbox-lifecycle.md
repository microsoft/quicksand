# Sandbox Lifecycle

*See [Under the Hood: Sandbox Lifecycle](../under-the-hood/02-sandbox-lifecycle.md) for how these fields translate to QEMU flags.*

## Quick start

```python
from quicksand import Sandbox, Mount, NetworkMode, Forward, Host, Guest

async with Sandbox(image="ubuntu") as sb:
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
    network_mode=NetworkMode.FULL,  # Internet access (default: MOUNTS_ONLY)
    port_forwards=[              # Either direction, one list
        Forward(Host(8080), Guest(80)),    # guest:80 reachable at host:8080
        Forward(Guest(3128), Host(8080)),  # host:8080 reachable at 10.0.2.101:3128
    ],
    mounts=[                     # Share host directories into the VM
        Mount("/host/code", "/mnt/code"),
    ],
    disk_size="10G",             # Expand disk (default: image size)
    accel="auto",                # Hardware acceleration (default: auto-detect)
    boot_timeout=None,           # Override boot timeout in seconds (default: auto)
    host_dns_proxy=False,        # Resolve guest DNS through the host (default: False)
    extra_qemu_args=[],          # Escape hatch for advanced QEMU flags
    save=None,                   # Auto-save VM state under this name on stop
    workspace=None,              # Base directory for saves/local images (default: CWD)
)
```

Most fields have sensible defaults. The minimal call is `Sandbox(image="alpine:3.23")` or `Sandbox(image="ubuntu")`.

`image` accepts any of:
- An OCI container reference (e.g. `"python:3.12-slim"`, `"ghcr.io/org/app:v1"`, or explicit `"oci://..."` / `"docker://..."`, pulled without Docker)
- A PyPI image package reference (e.g. `"pypi://quicksand-alpine"` or `"pypi://quicksand-alpine==0.11.1"`, cached in `~/.quicksand/cache/pypi/` without modifying your virtualenv)
- An installed packaged image name (`"alpine"`, `"ubuntu"`, `"alpine-desktop"`, `"ubuntu-desktop"`, `"quicksand-agent"`, `"quicksand-cua"`)
- A local built image name (`quicksand dev build-image ... --name my-app`)
- A saved sandbox name or path (e.g. `"my-env"`)

## Start modes

**Ephemeral** (default). The VM starts fresh and is discarded on stop.

```python
async with Sandbox(image="ubuntu") as sb:
    await sb.execute("apt install -y python3")
# python3 is gone — the VM was discarded
```

**Named save.** The VM auto-saves to disk when it stops.

```python
async with Sandbox(image="ubuntu", save="my-env") as sb:
    await sb.execute("apt install -y python3")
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
async with Sandbox(image="my-env", save="my-env-v2") as sb:
    await sb.execute("pip install numpy")
# saved to .quicksand/sandboxes/my-env-v2/
```

## Manual lifecycle

If you need finer control than `async with`:

```python
sb = Sandbox(image="ubuntu")
await sb.start()

# ... use the sandbox ...

await sb.stop()  # auto-saves if save= was set
```

## Properties

```python
sb.is_running       # bool — is the VM running?
sb.image_config     # ImageConfig | None. Container ENV, WORKDIR, ENTRYPOINT, CMD, USER
sb.accelerator      # Accelerator enum — KVM, HVF, WHPX, or TCG
sb.vnc_port         # int | None — VNC port for debugging (if display enabled)
sb.boot_timeout     # float — effective boot timeout in seconds
sb.boot_timing      # BootTiming | None. Per-phase boot timing breakdown
sb.qemu_command     # list[str]. Assembled QEMU command line
sb.active_mounts    # list[MountHandle] — currently mounted directories
```

## Progress callback

Track startup progress:

```python
def on_progress(stage: str, current: int, total: int):
    print(f"{stage}: {current}/{total}")

sb = Sandbox(image="ubuntu", progress_callback=on_progress)
```
