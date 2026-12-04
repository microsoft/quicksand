# File Exchange: Under the Hood

Companion to [File Exchange](../user-guide/04-file-exchange.md).

## CIFS mounts (default)

```python
Sandbox(
    image="ubuntu",
    mounts=[Mount("/host/code", "/mnt/code")],
)
```

CIFS mounts don't add any QEMU flags for the mount itself. Instead, `quicksand-net` intercepts guest TCP connections to `10.0.2.100:445` and relays them to Quicksand's pure-Python SMB3 server (`quicksand-smb`), which runs in-process inside the host Python application and listens on a private Unix domain socket on macOS/Linux (zero host TCP ports) or a loopback (`127.0.0.1`) TCP socket on Windows (no Administrator rights required).

> **Resource-isolation trade-off:** Because `quicksand-smb` runs in-process inside the host Python process, it shares the host interpreter's GIL, memory space, and file-descriptor table (bounded by per-server connection, frame-size, and open-FD limits). If a workload mounts host directories into untrusted guests and requires strict out-of-process filesystem serving, use `Mount(..., type="9p")` so QEMU handles host file I/O in its own OS process.

The guest agent then mounts the share directly via Linux's `mount(2)` syscall (when the agent advertises the `mount` capability, which removes any need for `/bin/mount` or `mount.cifs` in pristine images), falling back to a shell command on older packaged images:

```bash
mount -t cifs //10.0.2.100/QUICKSAND0 /mnt/code \
  -o username=guest,password=,sec=none,vers=3.0,nosharesock,port=445
```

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

Hot-mounts use the same CIFS mechanism. The in-process SMB3 server is already available (wired up at boot — `quicksand-net` relays `10.0.2.100:445` to the server over a private Unix domain socket on macOS/Linux or a loopback TCP listener on Windows), so adding a mount just:

1. Registers a new share name in the running SMB server
2. Sends a native `mount` RPC (or falls back to `mount -t cifs` on older agents) to the guest via the agent

No QEMU restart or new flags needed.

## 9p mounts

```python
Sandbox(
    image="ubuntu",
    network=NetworkPolicy.NONE,
    mounts=[Mount("/host/data", "/mnt/data", type="9p")],
)
```

9p mounts add QEMU flags at launch time:

```bash
-fsdev local,id=pb_fs_0,path=/host/data,security_model=none \
-device virtio-9p-pci,id=pb_9p_0,fsdev=pb_fs_0,mount_tag=pb9p0
```

| Flag | Purpose |
|---|---|
| `-fsdev local,...` | Expose a host directory to QEMU via the Plan 9 protocol |
| `security_model=none` | No UID/GID mapping — files appear as-is |
| `-device virtio-9p-pci,...` | Attach the filesystem as a virtio device the guest can mount |
| `mount_tag=pb9p0` | Tag used by the guest `mount -t 9p pb9p0 /mnt/data` command |

On MMIO machines such as `virt` (ARM64), the device type is `virtio-9p-device` instead of `virtio-9p-pci`.

Read-only 9p mounts add `,readonly=on` to the `-fsdev` flags.

## Why CIFS is the default

| | CIFS | 9p |
|---|---|---|
| Hot-mountable at runtime | Yes (share added to running SMB server) | No (requires QEMU flags at launch) |
| Works with `NetworkPolicy.NONE` | No (needs a network device) | Yes (uses virtio device, no network) |
| Host dependency | Pure-Python SMB server (bundled) | QEMU built-in |

CIFS is default because hot-mounting is the common case. 9p exists for the `NetworkPolicy.NONE` scenario where no network stack is configured at all.
