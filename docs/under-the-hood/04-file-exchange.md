# File Exchange: Under the Hood

Companion to [File Exchange](../user-guide/04-file-exchange.md).

## CIFS mounts (default)

```python
Sandbox(
    image="ubuntu",
    mounts=[Mount("/host/code", "/mnt/code")],
)
```

CIFS mounts don't add any QEMU flags for the mount itself. Instead, `quicksand-net` intercepts guest TCP connections to `10.0.2.100:445` and relays them to Quicksand's pure-Python SMB3 server (`quicksand-smb`):

- **macOS/Linux**: runs in a dedicated per-sandbox child subprocess (`python -m quicksand_smb --unix-socket ...`) listening on a private mode-0600 Unix domain socket (zero host TCP ports), keeping SMB frame parsing, Python GIL, memory, and open file descriptors isolated from the host orchestrator process.
- **Windows**: runs in-process on a persistent loopback (`127.0.0.1`) TCP listener (no Administrator rights required), bounded by per-server connection, frame-size, and open-FD caps. On Windows, if a workload mounts host directories into untrusted guests and requires strict out-of-process filesystem serving, opt into native Windows SMB (`QUICKSAND_WINDOWS_NATIVE_SMB=1`).

The guest agent mounts the share directly via Linux's `mount(2)` syscall (no `/bin/mount` or `mount.cifs` required in the guest), passing options such as `username=guest,sec=none,vers=3.0,nosharesock,port=445` (omitting empty `password=`, which the kernel rejects, and omitting `nosharesock` on Windows `MOUNTS_ONLY` relay mounts).

`nosharesock` forces a dedicated TCP connection per mount. Without it, a mount/unmount/mount cycle wedges because the kernel CIFS client tries to resume a session the server already closed.

For the bundled SMB server, Quicksand also appends `nobrl`: SMB byte-range locks
are not implemented, so the guest kernel handles locking locally instead.
This applies to both boot-time and hot mounts. Locks do not coordinate access
with the host or other mounts/sandboxes. Servers that support byte-range locks,
such as the optional native SMB backend, retain server-side locking.

Each mount gets its own SMB share name (`QUICKSAND0`, `QUICKSAND1`, ...). The SMB server maps each share name to the corresponding host directory.

## Hot-mounts

```python
handle = await sb.mount("/host/project", "/mnt/project")
```

Hot-mounts use the same CIFS mechanism. The per-sandbox SMB3 server is already available (wired up at boot — `quicksand-net` relays `10.0.2.100:445` to the dedicated SMB subprocess over a private Unix domain socket on macOS/Linux, or to the loopback TCP listener on Windows), so adding a mount just:

1. Registers a new share name in the running SMB server
2. Sends a native `mount` RPC to the guest via the agent

No QEMU restart or new flags needed.

## 9p mounts (macOS / Linux)

```python
Sandbox(
    image="ubuntu",
    network=NetworkPolicy.NONE,
    mounts=[Mount("/host/data", "/mnt/data", type="9p")],
)
```

9p mounts are supported on macOS and Linux (Windows requires CIFS). They add QEMU flags at launch time:

```bash
-fsdev local,id=pb_fs_0,path=/host/data,security_model=none \
-device virtio-9p-pci,id=pb_9p_0,fsdev=pb_fs_0,mount_tag=pb9p0
```

| Flag | Purpose |
|---|---|
| `-fsdev local,...` | Expose a host directory to QEMU via the Plan 9 protocol |
| `security_model=none` | No UID/GID mapping — files appear as-is |
| `-device virtio-9p-pci,...` | Attach the filesystem as a virtio device the guest can mount |
| `mount_tag=pb9p0` | Tag mounted by the guest agent's native `mount` RPC (`trans=virtio,version=9p2000.L`) |

On MMIO machines such as `virt` (ARM64), the device type is `virtio-9p-device` instead of `virtio-9p-pci`.

Read-only 9p mounts add `,readonly=on` to the `-fsdev` flags.

## Why CIFS is the default

| | CIFS | 9p (macOS / Linux) |
|---|---|---|
| Hot-mountable at runtime | Yes (share added to running SMB server) | No (requires QEMU flags at launch) |
| Works with `NetworkPolicy.NONE` | No (needs a network device) | Yes (uses virtio device, no network) |
| Host dependency | Pure-Python SMB server (bundled) | QEMU built-in (macOS / Linux only) |

CIFS is default because hot-mounting is the common case and works on all host platforms. 9p exists for the `NetworkPolicy.NONE` scenario on macOS and Linux where no network stack is configured at all.
