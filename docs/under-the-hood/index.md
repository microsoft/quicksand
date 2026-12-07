# Under the Hood

Quicksand is a VM harness for AI agents. It provides a Python API for running VMs that agents can interact with (executing commands, reading/writing files, browsing the web) with support for hot checkpointing, file sharing, GUI input, and cross-platform operation.

```mermaid
graph LR
    subgraph Host["Host"]
        HostFiles["Host Files"]
        subgraph Process["Python Process"]
            Code["Your Code"]
            subgraph SB["quicksand.Sandbox"]
                TCP["TCP Client"]
                FileSync["FileSync (CIFS / SMB)"]
                QMP["QMP Client"]
            end
        end
        subgraph QEMU["QEMU Process (bundled)"]
            subgraph Accel["KVM / HVF / WHPX (host)"]
                subgraph VM["Linux VM (bundled)"]
                    Agent["quicksand-guest-agent"]
                    Mount["/mnt/data"]
                    Desktop["Xfce4 + Xorg (desktop)"]
                end
            end
            VNC["VNC Server (desktop)"]
        end
    end

    Code <-->|".execute()"| SB
    Code <-->|".screenshot() / .type_text()"| SB
    SB -->|launches| QEMU
    TCP <-->|commands| Agent
    QMP <-->|"snapshots, input, screendump"| QEMU
    HostFiles <--> FileSync
    FileSync <-.->|sync| Mount
```

## Why This Approach?

LLMs are trained on data from real computers, including shell sessions, package managers, browsers, and GUIs. Agents work best when they get a full computer that matches what they already know how to operate. Quicksand gives each agent its own Linux VM. It is checkpointable, cross-platform, and has no system dependencies. Just `pip install`.

### What agents need from a sandbox

| Requirement | Why |
|-------------|-----|
| **Strong isolation** | Agents execute arbitrary code. Containers provide some isolation via namespaces, but they share the host kernel. A VM runs its own kernel behind a hypervisor — a stronger boundary. |
| **Save and restore** | Agents checkpoint before risky operations and roll back on failure. Ideally fast, reliable, and without root privileges. |
| **Cross-platform** | Agents run on developer machines — macOS, Linux, Windows. A Linux-only solution limits adoption. |
| **No system dependencies** | Fewer moving parts means easier setup. Ideally no Docker daemon, no cloud API keys, no admin privileges. |
| **Full OS** | A complete Linux environment — `apt install`, browsers, GUIs — so agents can use the tools they're familiar with. |

### Why not containers?

Containers are the natural starting point, but they have trade-offs in this context. They share the host kernel, which provides less isolation than a hypervisor boundary. Freezing and restoring a running container requires specialized kernel support and root privileges, and tends to be fragile across kernel versions. And containers are Linux-native. On macOS and Windows, Docker Desktop runs a Linux VM behind the scenes anyway.

### Why QEMU?

VMs address the above trade-offs well, but most VM tools have their own limitations. Firecracker is fast but Linux-only and needs root privileges. Apple's Virtualization.framework is macOS-only. Cloud VMs need network and API keys. WSL2 requires admin to enable and can't be bundled.

QEMU is larger than minimal single-OS VMMs (~15–44 MB wheel download depending on platform), but it's the only tool that works everywhere, supports checkpointing, runs as a normal user, and can be bundled into a pip package.

| | QEMU | Firecracker | vfkit | Cloud VMs | Containers |
|---|---|---|---|---|---|
| macOS + Linux + Windows | Yes | Linux-only | macOS-only | Yes | Linux-native* |
| Checkpointing | Yes | No | macOS 14+ | Varies | Fragile, needs root privileges |
| No root privileges required | Yes | No | Yes | N/A | Needs daemon or rootless setup |
| Bundleable (`pip install`) | Yes | No | No | No | No |
| Offline / local | Yes | Yes | Yes | No | Yes |

\* Docker Desktop runs a hidden VM on macOS and Windows.

**Future:** Firecracker can be swapped in on Linux for sub-100ms snapshots without changing the Python API. vfkit could be used on macOS 14+ for a smaller bundle.

---

## Package Structure

The project is a monorepo with 14 Python packages:

```
packages/
├── quicksand-core/                 # Core VM sandbox implementation
├── quicksand-net/                  # Bundled host-side userspace network stack (Go / gVisor netstack)
├── quicksand-qemu/                 # Bundled QEMU binaries (per-platform)
├── quicksand-kernel/               # Kernel + initramfs for unmodified container images
├── quicksand-smb/                  # Pure-Python SMB3 server for host-guest mounts
├── quicksand/                      # User-facing wrapper (re-exports core + contrib sandboxes)
├── contrib/                        # Pre-built sandbox packages
│   ├── quicksand-ubuntu/           # Bundled Ubuntu 24.04 wheel (~48 MB)
│   ├── quicksand-alpine/           # Bundled Alpine 3.23 wheel (~8 MB)
│   ├── quicksand-alpine-desktop/   # Alpine 3.23 + Xfce4 (pure-Python wrapper + docker/ -> GHCR)
│   ├── quicksand-ubuntu-desktop/   # Ubuntu 24.04 + Xfce4 (pure-Python wrapper + docker/ -> GHCR)
│   ├── quicksand-agent/            # Ubuntu + Python 3.12, uv, build tools (wrapper + docker/ -> GHCR)
│   └── quicksand-cua/              # Browser automation + Playwright, Chromium (wrapper + docker/ -> GHCR)
└── dev/                            # Dev/build/release packages
    ├── quicksand-build-tools/      # Shared build utilities for binary bundling
    └── quicksand-image-tools/      # Build & scaffold pristine VM images from Dockerfiles
```

**quicksand-core** — fundamental implementation. `Sandbox` class, host platform detection (`host/`), QEMU-specific subsystems (`qemu/`), and general utilities (`utils/`). No hard dependency on `quicksand-qemu`. QEMU binaries are located at runtime via `quicksand_qemu.get_bin_dir()` with a fallback to system QEMU. Depends on `quicksand-net` on supported platforms for host-enforced VM networking.

**quicksand-net** — static Go userspace network stack (gVisor `netstack`) attached to QEMU via `-netdev stream`. Enforces `NetworkPolicy` egress/ingress rules, Fake-IP DNS, TLS SNI / HTTP `Host` anti-fronting, anti-SSRF, SMB mount forwarding (`10.0.2.100:445`), and `Forward(...)` tunnels with zero root/admin privileges.

**quicksand-qemu** — pre-built QEMU binaries via `get_bin_dir()`. Installed by default with `quick-sandbox` (or `pip install quicksand-qemu`). Separate from core so the core works with any QEMU installation.

**quicksand-smb** — pure-Python SMB3 server for host-guest directory mounting. On macOS/Linux it runs in a dedicated per-sandbox child subprocess on a private Unix domain socket (`QuicksandSMBUnixServer`) relayed by `quicksand-net` with no TCP port opened on the host. On Windows it is served in-process by `quicksand-core` on a loopback-only TCP listener (`QuicksandSMBTCPServer`). No external dependencies.

**quicksand-build-tools** — shared build-time utilities for bundling native binaries into platform-specific wheels. Used by quicksand-qemu build hooks. Provides `BinaryBundler` with platform-specific logic for copying shared libraries, rewriting paths (install_name_tool on macOS, patchelf on Linux), and codesigning.

**quicksand** — user-facing package that re-exports from core and conditionally from all six contrib packages (`AlpineSandbox`, `UbuntuSandbox`, `AlpineDesktopSandbox`, `UbuntuDesktopSandbox`, `AgentSandbox`, `CuaSandbox`), plus the `quicksand` CLI (`run`, `pull`, `list`, `clean`, `dev`, etc.).

**packages/contrib/** — six equal pre-built sandbox packages, each exporting a `Sandbox` subclass. `quicksand-alpine` (~8 MB) and `quicksand-ubuntu` (~48 MB) fit under PyPI's 100 MB limit and bundle their disk images inside the wheel (`pypi://quicksand-alpine`, `pypi://quicksand-ubuntu`). The four larger environments (`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, `quicksand-cua`) ship pure-Python wrapper wheels whose `DEFAULT_IMAGE` pins their per-package multi-arch OCI image tag at `ghcr.io/microsoft/quicksand/<name>:<version>`, built from each package's `docker/` directory. Desktop images launch Xorg + Xfce4 via `/etc/quicksand/boot` when `enable_display=True`.

**quicksand-kernel**: Alpine's `linux-virt` kernel plus an initramfs holding `quicksand-init`, the static guest agent, `/sbin/mke2fs` (for Dockerless OCI ext4 creation via `quicksand.mkfs=1`), and the virtio (including GPU/input for desktops), ext4, 9p, and cifs modules (with on-demand `modprobe`). Shared boot path for all OCI container images, local images built with `quicksand dev build-image`, and shipped pristine image packages, so any container image can run without an embedded kernel, init system, or agent.

**quicksand-image-tools** — build tools: the `quicksand-image-tools` CLI and the quicksand guest agent Rust source.

---

## Core Abstractions

### Sandbox

The central orchestrator:

```python
from quicksand import Sandbox

async with Sandbox(image="ubuntu") as sb:
    result = await sb.execute("echo hello")
    print(result.stdout)
```

Key methods:

| Method | Description |
|--------|-------------|
| `await start()` / `await stop()` | VM lifecycle |
| `await execute(command)` | Run a shell command (`str`) or direct argv (`list[str]`), return `ExecuteResult` |
| `await create_user(name)` / `await delete_user(name)` | Create or remove a guest OS user account (returns `SandboxUser`) |
| `image_config` | `ImageConfig \| None`. OCI/Docker `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, `CMD` (and `default_command`) |
| `await save(name)` | Hot save — save disk state to `.quicksand/sandboxes/<name>/`, VM keeps running |
| `await checkpoint(tag)` | Ephemeral in-session snapshot (RAM + disk), not persisted |
| `await revert(tag)` | Restore VM to a named in-session checkpoint |
| `await screenshot(path)` | Save guest display as PNG (desktop mode) |
| `await type_text(text)` | Type a string via keyboard events (desktop mode) |
| `await press_key(*keys)` | Press a key combo (desktop mode) |
| `await mount(host, guest)` | Hot-mount a host directory into the running VM (returns `MountHandle`) |
| `await unmount(handle)` | Unmount a previously hot-mounted directory |
| `await mouse_move(x, y)` | Move mouse to absolute position (desktop mode) |
| `await mouse_click(button)` | Click a mouse button (desktop mode) |

### Sandbox kwargs

All configuration is passed as keyword arguments to `Sandbox(...)`:

| Kwarg | Description |
|-------|-------------|
| `image` | Required image reference. See [Image Resolution Order](docker-images.md#image-resolution-order). |
| `arch` | Target architecture (e.g., `"amd64"`, `"arm64"`). Auto-detected if `None`. Forces TCG emulation when cross-arch. |
| `memory` | Memory allocation (e.g., `"512M"`, `"2G"`) |
| `cpus` | Number of virtual CPUs |
| `mounts` | List of `Mount` for boot-time host directory sharing |
| `port_forwards` | List of `Forward(src, dst)` objects. `Forward(Host(port), Guest(port))` exposes a guest port on the host; `Forward(Guest(port), Host(port))` exposes a host service inside the guest. |
| `save` | Auto-save name on stop (on `Sandbox.__init__`, not `SandboxConfig`) |
| `workspace` | Workspace root for saves and local images (default: current working directory; on `Sandbox.__init__`, not `SandboxConfig`) |
| `network` | `NetworkPolicy \| Literal[False]`: `NetworkPolicy.deny_all()` (default), `NetworkPolicy.public()`, `NetworkPolicy.lan()`, `NetworkPolicy.allow_all()`, custom `NetworkPolicy(Egress.allow(...), Ingress.deny(...))`, or `False` (no guest NIC) |
| `extra_qemu_args` | Additional QEMU command line arguments |
| `boot_timeout` | VM boot timeout in seconds (default: auto; 60s HW-accelerated, 300s TCG) |
| `accel` | Hardware accelerator (`"auto"`, specific `Accelerator`, or `None`) |
| `disk_size` | Expand guest disk on start (e.g., `"10G"`) |
| `enable_display` | Enable VNC display for GUI input / screenshots (default: `False`) |

### ExecuteResult

```python
result = await sb.execute("ls /")
print(result.stdout)    # standard output
print(result.stderr)    # standard error
print(result.exit_code) # 0 = success
```

---

## quicksand-core Module Layout

`quicksand_core` is organized along two axes: **{host, qemu}** × **{concern}**.

```
quicksand_core/
├── _types.py               # Shared constants, config dataclasses, state dataclasses
├── host/                   # Host-side, not QEMU-specific
│   ├── arch.py             # Architecture enum + detection
│   ├── netstack.py         # HostNetStack supervisor and control API client for quicksand-net
│   ├── os_.py              # OS detection, accelerator detection, OS-level config
│   ├── quicksand_guest_agent_client.py   # HTTP fallback client for host→guest agent
│   ├── virtio_serial_agent_client.py     # Primary virtio-serial JSON-RPC agent client
│   └── smb.py              # SMB server hierarchy (QuicksandSMBUnixServer, QuicksandSMBTCPServer, WindowsSMBServer)
├── qemu/                   # QEMU-specific subsystems
│   ├── arch.py             # QEMU architecture configs (machine types, binary names)
│   ├── platform.py         # PlatformConfig, QEMU command building, runtime detection
│   ├── process.py          # VMProcessManager — QEMU subprocess lifecycle
│   ├── overlay.py          # OverlayManager — qcow2 overlay operations
│   ├── qmp.py              # QMPClient — TCP JSON-RPC for snapshots, input, display
│   ├── oci.py              # Dockerless OCI pull, whiteout merge, quicksand.mkfs=1 ext4 builder
│   ├── pypi.py             # On-demand pypi:// wheel download, verification, and cache
│   ├── save.py             # SaveWriter, SaveManifest
│   └── image_resolver.py   # Image resolution (OCI, pypi://, saves, local images, entry points)
├── sandbox/                # Sandbox orchestration (mixin architecture)
│   ├── _sandbox.py         # Sandbox class (composes all mixins)
│   ├── _lifecycle.py       # _LifecycleMixin — start, stop, boot sequence
│   ├── _execution.py       # _ExecutionMixin: execute, create_user, delete_user
│   ├── _checkpoints.py     # _CheckpointMixin: checkpoint, revert
│   ├── _saves.py           # _SaveMixin: hot save, validate_save
│   ├── _input.py           # _InputMixin: screenshot, keyboard, mouse
│   ├── _mounts.py          # _MountMixin: CIFS/9p mount operations (boot-time + dynamic)
│   └── _protocol.py        # _SandboxProtocol — shared mixin interface
└── utils/                  # General host utilities (hashing, paths, network)
```

### Architectural Axes

- **`host/`** — things that run on the host but are not QEMU-specific: OS detection, accelerator probing, the HTTP client that talks to the guest agent, and the cross-platform SMB server for CIFS file sharing. These would survive a switch to Firecracker or vfkit.

- **`qemu/`** — everything QEMU-specific: architecture configs, QEMU command line construction, the QEMU subprocess manager, overlay/checkpoint machinery, and the QMP client.

- **`sandbox/`** — orchestration layer that coordinates `host/` and `qemu/` through the mixin pattern.

---

## Sandbox Mixin Architecture

`Sandbox` is built by composing six mixins, each responsible for one concern:

```python
class Sandbox(_ExecutionMixin, _CheckpointMixin, _SaveMixin, _InputMixin, _LifecycleMixin, _MountMixin):
    ...
```

All mixins share state through flat typed attributes declared on `_SandboxProtocol`. There are no wrapper dataclasses. Each piece of state is a direct field on the sandbox instance (e.g., `_runtime_info`, `_resolved_image`, `_resolved_accel`, `_overlay_path`, `_qmp_client`, `_vnc_port`, etc.).

---

## Platform Abstraction

### Host detection (`host/`)

`host/arch.py` provides `Architecture` (enum: X86_64, ARM64) and host CPU detection.

`host/os_.py` provides OS-level configuration including accelerator detection:

| Class | Accelerator | Disk AIO |
|-------|-------------|----------|
| `LinuxConfig` | KVM | io_uring |
| `DarwinConfig` | HVF | default |
| `WindowsConfig` | WHPX | default |

### QEMU configuration (`qemu/`)

`qemu/arch.py` provides QEMU-specific arch configuration:

| Class | Default Machine | QEMU Binary | virtio Bus |
|-------|-----------------|-------------|------------|
| `X86_64Config` | Q35 | qemu-system-x86_64 | PCI |
| `ARM64Config` | VIRT | qemu-system-aarch64 | MMIO |

`qemu/platform.py` composes arch + OS into `PlatformConfig` and provides:
- `build_qemu_command(...)` — generates the full QEMU command line
- `get_platform_config()` — cached singleton for the current host
- `get_runtime()` — locates QEMU binaries (prefers `quicksand-qemu`, falls back to system)
- `get_accelerator()` — detects the best available accelerator

---

## QEMU Subsystems

### VMProcessManager (`qemu/process.py`)

Manages the QEMU subprocess: start, terminate (graceful then SIGKILL), console log capture, and unexpected-exit detection.

### OverlayManager (`qemu/overlay.py`)

Creates qcow2 overlays backed by base images via `qemu-img create -f qcow2 -b <base>`. Each sandbox gets a thin overlay (~256KB initially). The base image is never modified.

Supports overlay chains. Multiple overlays can be stacked, each backed by the previous one. The `get_overlay_chain()` method traverses backing files from top to base to reconstruct the chain. `_prepare_restored_chain()` fixes backing file paths via `qemu-img rebase -u` when restoring from a save.

### QMPClient (`qemu/qmp.py`)

Async JSON-RPC client over TCP (`-qmp tcp:127.0.0.1:{port},server,nowait`). TCP transport is used instead of Unix sockets for Windows compatibility. After connecting, completes the QMP capability negotiation, then accepts `execute(command, **args)` calls.

QMP is used for both VM control and input injection:

| QMP Command | Method | Purpose |
|-------------|--------|---------|
| `blockdev-snapshot-sync` | `_SaveMixin.save()` | Hot save — pivot to new overlay |
| `savevm` / `loadvm` | `checkpoint()` / `revert()` | In-session RAM+disk snapshots |
| `send-key` | `type_text()`, `press_key()` | Keyboard input injection |
| `input-send-event` | `mouse_move()`, `mouse_click()` | Mouse input injection (absolute coordinates) |
| `screendump` | `screenshot()` | Capture guest framebuffer |
| `query-mice` | `query_mouse_position()` | Get mouse device state |

### Save creation (`qemu/save.py`)

`create_save()` packages an overlay chain + manifest into a directory at `.quicksand/sandboxes/<name>/`. Returns a `SaveManifest`.

---

## Host Communication (`host/`)

### QuicksandGuestAgentClient (`host/quicksand_guest_agent_client.py`)

Host→guest client supporting length-prefixed JSON RPC over virtio-serial (primary, requires no guest networking) and HTTP over `quicksand-net`'s internal host-to-guest forward (fallback). Authenticates with a per-session bearer token passed via kernel cmdline and negotiates capabilities returned on authentication. Uses exponential backoff for transient errors during startup.

### SMBServer (`host/smb.py`)

Cross-platform SMB file sharing. `SMBServer` is the abstract base class. `QuicksandSMBUnixServer` (macOS/Linux default — pure-Python SMB3 server running in a dedicated per-sandbox child subprocess on a private Unix domain socket relayed by `quicksand-net`) and `QuicksandSMBTCPServer` (Windows default — the same pure-Python SMB3 server run in-process on a loopback-only TCP listener, no Administrator required) are the primary implementations. `WindowsSMBServer` (PowerShell `New-SmbShare` on port 445, relayed via `quicksand-net`) remains available as an opt-in via `QUICKSAND_WINDOWS_NATIVE_SMB=1`. Shares are named `QUICKSAND0`, `QUICKSAND1`, etc. Supports dynamic add/remove of shares at runtime for hot-mounting.

---

## Guest Agent (`packages/dev/quicksand-image-tools/quicksand_image_tools/quicksand-guest-agent/`)

Minimal Rust binary running inside the VM (alongside `src/bin/quicksand-init.rs` for pristine container images):
- Virtio-serial JSON-RPC listener (primary) and Axum HTTP server fallback (~1MB static binary)
- Bearer token authentication (token passed via kernel cmdline, read from `/proc/cmdline`), advertising supported capabilities (`stdin_streaming`, `argv`, `shell`, `env`, `mount`, `resize_fs`, `sync`)
- Multi-threaded tokio runtime for concurrent request handling
- Compiled during Docker image and `quicksand-kernel` builds via a multi-stage build

Operations (exposed as virtio-serial RPC methods and HTTP endpoints):

| Method / Endpoint | Purpose |
|-------------------|---------|
| `authenticate` / `POST /authenticate` | Validate bearer token and report agent capabilities |
| `execute` / `POST /execute` | Run a shell command or direct `argv` list, return `{stdout, stderr, exit_code}` |
| `execute_stream` / `POST /execute_stream` | Streaming command output (events over virtio-serial or SSE over HTTP) and optional streaming stdin |
| `create_user` / `delete_user` | Create or remove guest OS accounts |
| `mount` / `unmount` | Native Linux `mount(2)` / `umount2(2)` syscalls (no guest `mount` binary needed) |
| `resize_fs` | Online ext4 resize via `EXT4_IOC_RESIZE_FS` ioctl |
| `sync` / `fstrim` | Flush dirty pages (`sync(2)`) and discard freed blocks (`FITRIM` ioctl) |
| `ping` / `GET /ping` | Health check, returns `{pong: bool, pid: uint}` |

---

## File Sharing

Default mounts (boot-time and dynamic) use CIFS relayed through `quicksand-net` (9p is also supported at boot on macOS/Linux, including with `network=False`). The host runs an SMB server, and the guest mounts shares via the agent's native `mount` RPC (calling Linux `mount(2)` directly).

### Architecture

```
Host                                                Guest (10.0.2.15)
┌───────────────────────────┐   quicksand-net      ┌─────────────────────┐
│  quicksand-smb            │◄─── Unix socket ────│  guest-agent        │
│  (pure-Python SMB3)       │   (or 127.0.0.1     │  mount(2) CIFS      │
│  child subprocess / TCP   │    TCP on Windows)  │  //10.0.2.100:445   │
└───────────────────────────┘                     └─────────────────────┘
```

**SMB server hierarchy** (`host/smb.py`):
- `SMBServer` — abstract base class with `start()`, `stop()`, `add_share()`, `remove_share()`
- `QuicksandSMBUnixServer` — macOS/Linux default: pure-Python SMB3 server (`quicksand-smb`) running in a dedicated per-sandbox child subprocess on a private Unix domain socket relayed by `quicksand-net`. No TCP port opened on the host, no external dependencies.
- `QuicksandSMBTCPServer` — Windows default: the same pure-Python SMB3 server run in-process on a loopback-only (127.0.0.1) TCP listener relayed by `quicksand-net`. Requires no Administrator rights.
- `WindowsSMBServer` — Windows opt-in (`QUICKSAND_WINDOWS_NATIVE_SMB=1`): uses native `New-SmbShare` / `Remove-SmbShare` via PowerShell (port 445, relayed by `quicksand-net`).
- `create_smb_server()` — factory that returns the appropriate implementation.

### Boot-time mounts

Declared via the `mounts` kwarg to `Sandbox()`:
```python
Sandbox(
    image="ubuntu",
    mounts=[Mount("/host/data", "/mnt/data", readonly=True)],
)
```

After the guest agent connects, `_mount_shares()` creates shares via `add_share()` and mounts them in the guest via the agent's native `mount` RPC.

### Dynamic hot-mounts

Added to a running sandbox via `mount()` / `unmount()`:
```python
handle = await sb.mount("/host/data", "/mnt/data")
await sb.execute("ls /mnt/data")
await sb.unmount(handle)
```

Reuses the same SMB server instance (lazily started on first mount). No QEMU restart or pre-allocation is needed. CIFS is network-based, so shares can be added at any time.

### Network requirement

Mounts work with any `NetworkPolicy` (the default `NetworkPolicy.deny_all()`, `NetworkPolicy.public()`, or custom rules). `quicksand-net` intercepts guest traffic to `10.0.2.100:445` and forwards it to the host SMB server over a private Unix socket (macOS/Linux) or loopback TCP (Windows), even when all outbound internet traffic is denied. `network=False` disables the guest NIC entirely and does not support CIFS mounts (use 9p mounts on macOS/Linux instead).

### Guest-side mount path

The guest agent mounts shares directly via Linux's `mount(2)` syscall, passing `username=guest,sec=none,vers=3.0,port=445,nosharesock,nobrl` for the bundled SMB server (and configured credentials with `sec=ntlmssp` when using the optional native Windows SMB backend).

In every `NetworkPolicy` (default deny-all, `PUBLIC`, `PUBLIC`+`LAN`, or custom rules), `10.0.2.100:445` is the virtual SMB endpoint intercepted by `quicksand-net` and forwarded directly to the host SMB server over a private Unix socket (macOS/Linux) or loopback TCP (Windows). Destinations inside `10.0.2.0/24` other than registered pinholes (such as virtual gateway `10.0.2.2`) always fail closed; use `Forward(Guest(...), Host(...))` to expose host services to the guest.

---

## Save and Persistence

### Hot Save

`save()` uses QMP `blockdev-snapshot-sync` to atomically pivot the VM to a new overlay. The existing overlay is frozen and consistent, and the VM keeps running:

```
1. sync guest filesystem buffers (via guest agent)
2. QMP blockdev-snapshot-sync → QEMU pivots writes to new overlay; current overlay frozen
3. update _overlay_path to the new overlay
4. copy the frozen overlay chain + manifest → .quicksand/sandboxes/<name>/
```

Because sandboxes always start from a fresh or load-restored overlay (directly backed by the base image), the frozen overlay is always self-contained. No rebase is needed.

QEMU is launched with `-qmp tcp:127.0.0.1:{port},server,nowait` and the QMP client connects during `start()`.

### Persistence Model

| How | Mechanism | Use case |
|-----|-----------|----------|
| `Sandbox(image="X", save="Y")` | Auto-save to `.quicksand/sandboxes/Y/` on `stop()` | Persist work across sessions |
| `Sandbox(image="X")` where `X` is a save name | Load from `.quicksand/sandboxes/X/` on `start()` | Resume from saved state |
| `await sb.save("name")` | Manual hot save, VM keeps running | Mid-session snapshot to disk |
| `await sb.checkpoint("tag")` | Ephemeral in-session snapshot (RAM + disk), not persisted | In-session rollback points |
| `await sb.revert("tag")` | Restore VM to a named in-session checkpoint | Roll back during a session |

Saves are the only persistence mechanism. There are no persistent overlay directories. Every sandbox runs from a temp overlay that is discarded on stop (unless `save=` causes an auto-save first).

### Save Format (v7)

A directory at `.quicksand/sandboxes/<name>/` containing:
- `manifest.json`: version (7), `config` (`SandboxConfig`), `arch`, `base_sha256`, `base_source`, `base_path`, overlay chain list
- `overlays/0.qcow2` — bottom overlay (backed by the base image)
- `overlays/1.qcow2`, `overlays/2.qcow2`, ... — subsequent overlays in the chain (each backed by the previous)

The overlay chain is stored bottom-to-top. `overlays/0.qcow2` is backed by the base image, and each subsequent overlay is backed by the previous one. Only session-local overlays are stored. On restore, the base image SHA-256 digest is verified and backing file paths are fixed via `qemu-img rebase -u`.

`save()` returns a `SaveManifest` with fields: `version`, `config` (`SandboxConfig`), `arch`, `base_sha256`, `base_source`, `base_path`.

---

## Desktop Sandbox Architecture

Desktop sandboxes extend headless sandboxes with a full graphical environment. When `enable_display=True`, QEMU creates additional virtual devices and starts a VNC server.

### Display Stack

**Guest side:** Xorg + Xfce4 desktop environment launched by `/etc/quicksand/boot` (spawned by `quicksand-init`; Xorg/Xfce restarted by the hook's keep-alive loops). The modesetting Xorg driver renders to the virtio-gpu framebuffer. `SWcursor=true` in xorg.conf ensures the cursor is rendered into the framebuffer (visible in screenshots).

**Host side:** QEMU VNC server on a local port. The `vnc_port` property exposes the port for debugging with a VNC viewer.

### Input Injection

Input is injected from the host via QMP commands, which QEMU translates into virtual hardware events:

- **Keyboard:** QMP `send-key` → virtio-keyboard-pci → Linux kernel → Xorg. Characters are mapped to QKeyCode values with shift-key handling. `hold_time=1` (1ms) is used in `type_text()` for speed (default 100ms blocks the QMP connection per character).

- **Mouse:** QMP `input-send-event` with absolute coordinates (0-32767 range) → usb-tablet (via usb-ehci) → Linux kernel → Xorg. Absolute positioning avoids the need for mouse acceleration or relative movement tracking.

### Screenshot Pipeline

1. `screenshot(path)` calls QMP `screendump` to capture the framebuffer
2. QEMU writes PPM binary (P6). Most builds lack PNG support.
3. `_convert_to_png()` in `_input.py` converts PPM→PNG using pure Python `struct` + `zlib` (no external tools required)
4. If the output is already PNG (magic bytes check), it's copied as-is

### QEMU Device Configuration

Headless mode (`enable_display=False`):
```
-nographic -vga none -serial stdio
```

Desktop mode (`enable_display=True`):
```
-device virtio-gpu-pci          # paravirtualized GPU (virtio-vga on x86_64)
-device virtio-keyboard-pci     # paravirtualized keyboard
-device usb-ehci                # USB controller
-device usb-tablet              # USB tablet for absolute mouse positioning
-display vnc=127.0.0.1:{display} # VNC server on localhost (port = 5900 + display)
```

### Desktop Image Variants

| Image | Boot | Desktop | Browser |
|-------|------|---------|---------|
| Alpine Desktop | `quicksand-init` + `/etc/quicksand/boot` | Xorg + Xfce4 | Chromium |
| Ubuntu Desktop | `quicksand-init` + `/etc/quicksand/boot` | Xorg + Xfce4 | Firefox ESR |

Both start Xfce4 directly as the `quicksand` user (no display manager), use Mesa software rendering (`LIBGL_ALWAYS_SOFTWARE=1`), and run the quicksand guest agent for command execution.

---

## Image Distribution

### Installing Images

All six pre-built environment packages follow one symmetric packaging pattern (`pip install 'quick-sandbox[<name>]'`), with two backing strategies chosen strictly by image size:

```bash
pip install 'quick-sandbox[ubuntu]'          # Ubuntu 24.04 headless (~48 MB bundled wheel)
pip install 'quick-sandbox[alpine]'          # Alpine 3.23 headless (~8 MB bundled wheel)
pip install 'quick-sandbox[alpine-desktop]'  # Alpine Xfce4 + Chromium (~3 KB wrapper -> GHCR OCI)
pip install 'quick-sandbox[ubuntu-desktop]'  # Ubuntu Xfce4 + Firefox (~3 KB wrapper -> GHCR OCI)
pip install 'quick-sandbox[agent]'           # Python 3.12 agent (~3 KB wrapper -> GHCR OCI)
pip install 'quick-sandbox[cua]'             # Playwright + Chromium (~3 KB wrapper -> GHCR OCI)
pip install 'quick-sandbox[dev]'             # quicksand-image-tools
```

Or pre-pull any OCI or PyPI image into `~/.quicksand/cache/` without installing extra packages (`quicksand pull python:3.12-slim`, `quicksand pull pypi://quicksand-alpine`).

Every contrib package provides a `<Name>Sandbox` subclass with pre-configured defaults (accepting `**kwargs`). Bundled-wheel packages (`quicksand-alpine`, `quicksand-ubuntu`) also register an `ImageProvider` (`typing.Protocol`) via `quicksand.images` entry points and default to `pypi://quicksand-<name>`. The four >100 MB packages (`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, `quicksand-cua`) are pure-Python wheels that pin `ghcr.io/microsoft/quicksand/<name>:<version>` directly (no `quicksand.images` entry point needed, and users can also pass the GHCR reference directly to `Sandbox(image=...)` without installing the wrapper).

### Image Discovery

Image packages register via `quicksand.images` entry points:
```toml
[project.entry-points."quicksand.images"]
ubuntu = "quicksand_ubuntu:image"
```

Image resolution uses these entry points for explicit `pypi://<package>` references (used by `AlpineSandbox` and `UbuntuSandbox`) and when restoring package-backed saves; bare names never intercept installed entry points. Each provider implements `ImageProvider` (`typing.Protocol`) and returns a `ResolvedImage` (with `name`, `chain`, `kernel`, `initrd`, `guest_arch`, `config`).

### OCI Registry Images

Container images can also be pulled directly from OCI registries over HTTPS without Docker and converted to ext4 via a one-shot `quicksand.mkfs=1` VM. See [Docker & OCI Images: Under the Hood](docker-images.md) for the full pipeline and cache layout (`~/.quicksand/cache/oci/`).

---

## QEMU Command Construction

`qemu/platform.py:build_qemu_command()` assembles the full command from `RuntimeInfo`, individual path arguments (`kernel_path`, `initrd_path`, `overlay_path`), `ResolvedAccelerator`, and config. The key flags and rationale:

### Machine and resources

```
-nodefaults             # blank slate — only explicitly configured devices
-machine {type}         # q35 (x86_64) or virt (ARM64)
-m {memory}             # guest RAM
-smp {cpus}             # virtual CPU count
```

`-nodefaults` prevents QEMU from creating its usual set of default devices (floppy, CD-ROM, VGA, serial). Every device is explicit.

### CPU and acceleration

```
-cpu host               # expose real host CPU features (with hardware accel)
-accel {kvm|hvf|whpx}   # hardware virtualization
```

`-cpu host` passes the physical CPU's feature flags through to the guest, providing near-native performance. ARM64 without hardware acceleration uses `-cpu max` (software emulation requires an explicit model).

Acceleration is auto-detected. KVM is found via `/dev/kvm`, HVF via `sysctl kern.hv_support`, and WHPX via PowerShell WMI query. Falls back to TCG (software emulation, ~10-100x slower) when none are available.

### Storage with IOThreads

```
-object iothread,id=iothread0
-drive file={overlay},format=qcow2,if=none,id=drive0,aio={io_uring|threads}
-device virtio-blk-{pci|device},drive=drive0,iothread=iothread0
```

`if=none` creates the drive backend without auto-attaching a device, so we can attach it manually with an iothread. IOThreads offload disk I/O processing to a dedicated thread, improving concurrent I/O throughput on all platforms.

`aio=io_uring` (Linux only) uses the modern io_uring kernel API instead of blocking threads for async I/O, reducing disk latency by ~50%. Falls back to `threads` on macOS and Windows.

`virtio-blk-pci` (Q35) or `virtio-blk-device` (VIRT) is the paravirtualized block device. It is much faster than emulated IDE or SCSI.

### Display and console

Headless mode:
```
-nographic      # no graphical window
-vga none       # no VGA hardware emulation
-serial stdio   # serial console → terminal (for boot log capture)
```

Quicksand runs headless by default. `-nographic` alone still emulates VGA hardware. `-vga none` eliminates it entirely. `-serial stdio` connects the VM's console to the parent process's stdio, allowing boot log capture for debugging.

Desktop mode (`enable_display=True`):
```
-device virtio-gpu-pci               # paravirtualized GPU (virtio-vga on x86_64)
-device virtio-keyboard-pci          # paravirtualized keyboard
-device usb-ehci                     # USB 2.0 controller
-device usb-tablet                   # absolute-position mouse
-display vnc=127.0.0.1:{display}     # VNC server on localhost (port = 5900 + display)
```

virtio-gpu provides a paravirtualized display. The usb-tablet provides absolute mouse positioning (0-32767 range), which avoids the complexity of relative mouse acceleration. VNC is bound to localhost only for security.

### Direct kernel boot

```
-kernel {vmlinuz}
-initrd {initrd.img}
-append "root=/dev/vda rw console=ttyS0 quiet quicksand_token={token} quicksand_port={port} ..."
```

Direct kernel boot skips BIOS, UEFI, and the bootloader (GRUB etc.), cutting boot time significantly. The kernel cmdline passes agent configuration (`quicksand_token`, `quicksand_port`) that the guest agent reads from `/proc/cmdline` at startup. Windows adds `noapic` to work around IO-APIC issues with WHPX.

### Networking

```
-netdev stream,id=net0,addr.type=unix,addr.path={netstack_socket}   # or addr.type=inet,addr.host=127.0.0.1,addr.port={port} on Windows
-device virtio-net-pci,netdev=net0                                   # virtio-net-device on ARM64 virt
-global virtio-net-pci.romfile=                                      # disable PXE boot ROM on x86_64 (saves ~100-200ms)
```

User-mode networking (`quicksand-net`, attached over QEMU `-netdev stream`) requires no root privileges. The guest gets a private IP (`10.0.2.15`), and `quicksand-net` acts as the virtual router and policy engine. The default `NetworkPolicy.deny_all()` blocks guest-initiated outbound connections while keeping the host SMB mount tunnel and configured `Forward` tunnels open. `NetworkPolicy.public()` enables public internet access, `NetworkPolicy.lan()` enables RFC 1918 / ULA networks, `NetworkPolicy.allow_all()` enables both, custom `NetworkPolicy(...)` enforces ordered egress/ingress rules, and `network=False` omits the NIC entirely.

For host→guest HTTP agent fallback (when virtio-serial is not used), `quicksand-net` opens a loopback-only internal ingress listener forwarding to the guest agent port.

### QMP

```
-qmp tcp:127.0.0.1:{port},server,nowait
```

Starts the QMP server on a random free port alongside QEMU. TCP transport is used instead of a Unix socket for Windows compatibility. The host QMPClient connects during `start()` after the guest agent is up.

### Performance by platform

| Platform | Machine | Disk AIO | IOThreads |
|----------|---------|----------|-----------|
| Linux x86_64 + KVM | q35 | io_uring | Yes |
| Linux ARM64 + KVM | virt | io_uring | Yes |
| macOS (HVF) | q35/virt | threads | Yes |
| Windows (WHPX) | q35/virt | threads | Yes |
| Any + TCG | q35/virt | varies | Yes |

---

## Boot Sequence

### Headless

1. QEMU loads the shared kernel and initrd directly (no bootloader) from `quicksand-kernel`
2. `quicksand-init` in the initramfs loads boot-critical modules, brings up `lo`/`eth0`, mounts `/dev/vda`, stages the guest agent and on-demand `modprobe` into `/run/quicksand`, switches root, spawns `/etc/quicksand/boot` in the background if present, and supervises the agent directly as PID 1
3. Agent reads `quicksand_token` (and `quicksand_port` for HTTP fallback) from `/proc/cmdline` and listens on virtio-serial (or HTTP)
4. QMP server starts alongside QEMU
5. Host connects and authenticates with the guest agent and QMPClient
6. Host starts SMB server and mounts configured shares via native agent `mount` RPCs
7. Sandbox ready

### Desktop

1-6. Same as headless
7. VNC port is recorded from QEMU launch args
8. `/etc/quicksand/boot` loads GPU/input modules via `/run/quicksand/modprobe`, starts udev, dbus, Xorg (with per-boot MIT-MAGIC-COOKIE), and Xfce4
9. Sandbox ready. `screenshot()`, `type_text()`, and `mouse_*()` are now available

---

## Key Files

| File | Purpose |
|------|---------|
| `quicksand_core/sandbox/_sandbox.py` | `Sandbox` class — composes all mixins, `stop()` auto-save logic |
| `quicksand_core/sandbox/_lifecycle.py` | VM start/stop, disk setup, agent/QMP connection |
| `quicksand_core/sandbox/_execution.py` | `execute`, `create_user`, `delete_user` |
| `quicksand_core/sandbox/_checkpoints.py` | `checkpoint`, `revert` |
| `quicksand_core/sandbox/_saves.py` | `save`, `validate_save` |
| `quicksand_core/sandbox/_input.py` | `screenshot`, `type_text`, `press_key`, `mouse_move`, `mouse_click` |
| `quicksand_core/sandbox/_mounts.py` | `MountController` (`sb.mounts`) and CIFS/9p mount orchestration (boot-time + dynamic hot-mounts) |
| `quicksand_core/sandbox/_protocol.py` | `_SandboxProtocol` — shared mixin interface |
| `quicksand_core/_types.py` | Type definitions, constants, `SandboxConfig`, `Key`, `NetworkPolicy`, `Egress`, `Ingress`, `Forward`, `ForwardBinding` |
| `quicksand_core/sandbox/_network.py` | `NetworkController` (`sb.network.{egress, ingress}`) and `PortForwardsController` (`sb.port_forwards`) for live policy updates, dynamic forwards, and audit events |
| `quicksand_core/host/netstack.py` | `HostNetStack` supervisor and control client for the `quicksand-net` sidecar |
| `quicksand_core/host/arch.py` | `Architecture` enum and host CPU detection |
| `quicksand_core/host/os_.py` | OS configs, accelerator detection |
| `quicksand_core/host/virtio_serial_agent_client.py` | Primary virtio-serial JSON-RPC client for guest agent |
| `quicksand_core/host/quicksand_guest_agent_client.py` | HTTP fallback client for guest agent |
| `quicksand_core/host/smb.py` | SMB server hierarchy (`SMBServer` ABC, `QuicksandSMBUnixServer`, `QuicksandSMBTCPServer`, `WindowsSMBServer`) |
| `quicksand_core/qemu/arch.py` | QEMU arch configs (`X86_64Config`, `ARM64Config`) |
| `quicksand_core/qemu/platform.py` | `PlatformConfig`, QEMU command building, runtime detection |
| `quicksand_core/qemu/process.py` | `VMProcessManager` — QEMU subprocess lifecycle |
| `quicksand_core/qemu/overlay.py` | `OverlayManager` — qcow2 overlay creation and chain management |
| `quicksand_core/qemu/qmp.py` | `QMPClient` — TCP QMP for snapshots, input, and display |
| `quicksand_core/qemu/oci.py` | Dockerless OCI pull, layer whiteout merger, `quicksand.mkfs=1` ext4 builder |
| `quicksand_core/qemu/pypi.py` | On-demand `pypi://` wheel fetching, SHA-256 verification, and cache |
| `quicksand_core/qemu/save.py` | `SaveWriter`, `SaveManifest` |
| `quicksand_core/qemu/image_resolver.py` | Image resolution (OCI, `pypi://`, saves, local images, entry points) |
| `packages/dev/quicksand-image-tools/quicksand_image_tools/quicksand-guest-agent/` | Rust guest agent source |

---

## Glossary

| Term | Definition |
|------|------------|
| **[QEMU](https://www.qemu.org/docs/master/)** | Quick Emulator — open-source machine emulator and virtualizer used by quicksand to run VMs with hardware acceleration. |
| **[qcow2](https://www.qemu.org/docs/master/system/images.html#cmdoption-image-formats-arg-qcow2)** | QEMU Copy-On-Write v2 — disk image format supporting snapshots, compression, and backing files. |
| **[Overlay](https://www.qemu.org/docs/master/system/images.html#disk-image-backing-files)** | A qcow2 that uses another image as its backing file. Writes go to the overlay; reads fall through to the base. Keeps the base image pristine. |
| **[Direct kernel boot](https://www.qemu.org/docs/master/system/linuxboot.html)** | Loading the Linux kernel directly via QEMU's `-kernel` flag, bypassing BIOS/bootloaders. Cuts boot time from ~10s to under 1s with `quicksand-init`. |
| **initrd** | Initial ramdisk — a temporary root filesystem loaded into memory at boot to mount the real root. |
| **Kernel cmdline** | Parameters passed to the Linux kernel via QEMU's `-append` flag; readable from `/proc/cmdline` inside the VM. Quicksand passes the agent token and port this way. |
| **[Hardware acceleration](https://www.qemu.org/docs/master/system/introduction.html#virtualisation-accelerators)** | Using CPU virtualization extensions for near-native VM performance: **KVM** (Linux), **HVF** (macOS), **WHPX** (Windows). |
| **[TCG](https://www.qemu.org/docs/master/devel/tcg.html)** | Tiny Code Generator — QEMU's software emulation fallback. ~10-50x slower but works everywhere. |
| **[Machine type](https://www.qemu.org/docs/master/system/invocation.html#hxtool-1)** | Virtual hardware platform: **Q35** (modern Intel chipset, x86_64), **VIRT** (ARM64 paravirt). |
| **[virtio](https://www.qemu.org/docs/master/system/devices/virtio.html)** | Paravirtualized I/O — efficient virtual devices where the guest knows it's virtualized. Used for disk, network, and filesystem sharing. |
| **CIFS** | Common Internet File System — the protocol used by quicksand for host→guest file sharing. The host runs a pure-Python SMB3 server (`quicksand-smb`); the guest agent mounts shares via its native `mount` RPC. |
| **User-mode networking (`quicksand-net`)** | Host-side Go userspace TCP/IP stack (gVisor `netstack`) attached to QEMU via `-netdev stream`. Guest gets IP `10.0.2.15`, virtual gateway `10.0.2.2`, DNS `10.0.2.3`, and SMB pinhole `10.0.2.100:445`. Enforces `NetworkPolicy` egress/ingress rules without root/admin privileges. |
| **[QMP](https://www.qemu.org/docs/master/interop/qmp-intro.html)** | QEMU Machine Protocol — JSON-RPC protocol for host-side VM control (block snapshots, input injection, display capture). TCP transport. |

---

## References

- [QEMU System Emulation User's Guide](https://www.qemu.org/docs/master/system/invocation.html)
- [QEMU Machine Protocol](https://www.qemu.org/docs/master/interop/qmp-intro.html)
- [qemu-img Documentation](https://qemu.readthedocs.io/en/latest/tools/qemu-img.html)
- [QEMU 9pfs Setup Guide](https://wiki.qemu.org/Documentation/9psetup)
- [VirtIO Devices](https://www.qemu.org/docs/master/system/devices/virtio/index.html)
