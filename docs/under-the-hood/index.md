# Under the Hood

Quicksand gives AI agents isolated Linux VMs with a Python API — hot checkpoints, file sharing, GUI control, and host-enforced networking, with no Docker daemon or root privileges.

```mermaid
graph LR
    subgraph Host["Host"]
        HostFiles["Host Files"]
        subgraph Process["Python Process"]
            Code["Your Code"]
            subgraph SB["quicksand.Sandbox"]
                AgentClient["Virtio-Serial / HTTP Client"]
                QMP["QMP Client"]
            end
        end
        Net["quicksand-net (netstack)"]
        SMB["quicksand-smb (SMB3)"]
        subgraph QEMU["QEMU Process (bundled)"]
            subgraph Accel["KVM / HVF / WHPX"]
                subgraph VM["Linux VM (quicksand-kernel)"]
                    Agent["quicksand-guest-agent"]
                    Mount["/mnt/data"]
                    Desktop["Xfce4 + Xorg (desktop)"]
                end
            end
            VNC["VNC Server (desktop)"]
        end
    end

    Code <--> SB
    SB -->|launches| QEMU
    AgentClient <-->|commands| Agent
    QMP <-->|"snapshots, input, screendump"| QEMU
    QEMU <-->|"-netdev stream"| Net
    Net <--> SMB
    HostFiles <--> SMB
    SMB <-.->|CIFS| Mount
```

## Chapters

Each chapter pairs with its [User Guide](../user-guide/) counterpart and documents one subsystem in full:

| Chapter | What it covers |
|---|---|
| [Installation](01-installation.md) | Bundled `quicksand-qemu` and `quicksand-kernel` wheels, QEMU 7.2+ `-netdev stream` requirement, platform wheel matrix, and PyPI vs. GHCR image packaging. |
| [Docker & OCI Images](docker-images.md) | Dockerless OCI registry pulls, pure-Python layer merging, ephemeral `quicksand.mkfs=1` ext4 builds, `pypi://` caching, and image resolution order. |
| [Sandbox Lifecycle](02-sandbox-lifecycle.md) | How `Sandbox` kwargs map to QEMU flags, machine types (`virt` / `q35`), hardware acceleration (`KVM` / `HVF` / `WHPX` / TCG), and virtio buses. |
| [Running Commands](03-running-commands.md) | Direct kernel boot, `quicksand-guest-agent` token injection, virtio-serial JSON-RPC (with HTTP fallback), direct `argv`, streaming stdout/stdin, and guest users. |
| [File Exchange](04-file-exchange.md) | Default CIFS mounts via `quicksand-smb` and `quicksand-net` (Unix-socket subprocess on macOS/Linux, loopback TCP on Windows), hot-mounts, and 9p fallback. |
| [Save and Rollback](05-save-and-rollback.md) | Copy-on-write qcow2 overlay chains, QMP `savevm`/`loadvm` checkpoints, `blockdev-snapshot-sync` hot saves (Save Format v8), and persistence layout. |
| [Desktop Control](06-desktop-control.md) | `virtio-gpu`, VNC, QMP `screendump` PPM-to-PNG conversion, `send-key` typing, and absolute `usb-tablet` mouse injection. |
| [Network and Isolation](07-network-and-isolation.md) | Host-side `quicksand-net` (gVisor `netstack`), virtual address map, Fake-IP DNS and L7 SNI/`Host` inspection, anti-SSRF/NAT64 defenses, Protocol v5 control API, and concurrency caps. |
| [Performance](08-performance.md) | Direct kernel boot, CPU acceleration, IOThreads, Linux `io_uring`, TRIM/discard flags, and snapshot overhead. |

## Why QEMU?

LLMs are trained on real Linux computers (shells, package managers, browsers, GUIs). Containers share the host kernel and need root or a hidden VM on macOS/Windows; single-OS VMMs like Firecracker or vfkit sacrifice cross-platform reach. QEMU is the only VMM that runs unprivileged across macOS, Linux, and Windows, supports hot checkpoints, and bundles cleanly into `pip` wheels.

| | QEMU | Firecracker | vfkit | Cloud VMs | Containers |
|---|---|---|---|---|---|
| macOS + Linux + Windows | Yes | Linux-only | macOS-only | Yes | Linux-native* |
| Checkpointing | Yes | No | macOS 14+ | Varies | Fragile, needs root |
| No root privileges | Yes | No | Yes | N/A | Daemon / rootless setup |
| Bundleable (`pip install`) | Yes | No | No | No | No |
| Offline / local | Yes | Yes | Yes | No | Yes |

\* Docker Desktop runs a hidden VM on macOS and Windows.

## Monorepo & Core Layout

```
packages/
├── quicksand/                  # User-facing facade + CLI (re-exports core + contrib sandboxes)
├── quicksand-core/             # Core VM orchestration (host/, qemu/, sandbox/, utils/)
├── quicksand-net/              # Go userspace network stack (gVisor netstack)
├── quicksand-qemu/             # Bundled per-platform QEMU binaries
├── quicksand-kernel/           # Shared Linux kernel + initramfs (quicksand-init + guest agent)
├── quicksand-smb/              # Pure-Python SMB3 server for host-guest mounts
├── contrib/                    # Pre-built sandboxes: alpine, ubuntu, *-desktop, agent, cua
└── dev/                        # quicksand-build-tools, quicksand-image-tools (Rust guest agent)
```

`quicksand_core` splits along two axes so host components survive a future VMM swap (e.g. Firecracker or vfkit):

- **`host/`** — VMM-agnostic host pieces: OS/arch/accelerator detection, `HostNetStack` (`quicksand-net`), virtio-serial/HTTP guest agent clients, and the `SMBServer` hierarchy.
- **`qemu/`** — QEMU-specific subsystems: command builder (`platform.py`), process manager, qcow2 overlay manager, QMP client, Dockerless OCI/PyPI fetchers, and save/image resolvers (`SAVE_VERSION = 8`).
- **`sandbox/`** — `Sandbox` composed from focused mixins (`_LifecycleMixin`, `_ExecutionMixin`, `_CheckpointMixin`, `_SaveMixin`, `_InputMixin`, `_MountMixin`) plus live controllers (`sb.network`, `sb.port_forwards`, `sb.mounts`).

## References

- [QEMU System Emulation User's Guide](https://www.qemu.org/docs/master/system/invocation.html)
- [QEMU Machine Protocol (QMP)](https://www.qemu.org/docs/master/interop/qmp-intro.html)
- [qemu-img Documentation](https://qemu.readthedocs.io/en/latest/tools/qemu-img.html)
- [VirtIO Devices](https://www.qemu.org/docs/master/system/devices/virtio/index.html)
