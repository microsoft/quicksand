# File Exchange: Under the Hood

Companion to [File Exchange](../user-guide/04-file-exchange.md).

Quicksand resolves host paths and applies the [mount validation rules](../user-guide/04-file-exchange.md#mount-validation-rules) before passing those same paths to the SMB server or QEMU's 9p device.

## CIFS mounts (default)

```python
from quicksand import Mount, UbuntuSandbox

UbuntuSandbox(
    mounts=[Mount("/host/code", "/mnt/code")],
)
```

CIFS mounts add no QEMU flags of their own. Instead, `quicksand-net` intercepts guest TCP traffic to `10.0.2.100:445` and relays it to the host SMB server (`quicksand_core/host/smb.py`):

| Host | Server class | Transport & isolation |
|---|---|---|
| macOS / Linux (default) | `QuicksandSMBUnixServer` | Dedicated per-sandbox child subprocess (`python -m quicksand_smb --unix-socket ...`) on a private mode-0600 Unix domain socket (zero host TCP ports; isolates SMB parsing, GIL, memory, and FDs from the host process) |
| Windows (default) | `QuicksandSMBTCPServer` | Pure-Python `quicksand-smb` run in-process on a loopback-only (`127.0.0.1`) TCP listener (no Administrator rights; bounded by connection, frame-size, and open-FD caps) |
| Windows (opt-in) | `WindowsSMBServer` | Native Windows SMB via PowerShell `New-SmbShare` on port 445 (`QUICKSAND_WINDOWS_NATIVE_SMB=1`) for strict out-of-process serving to untrusted guests |

The guest agent mounts each share (`QUICKSAND0`, `QUICKSAND1`, ...) directly via Linux's `mount(2)` syscall — no guest `/bin/mount` or `mount.cifs` binary is needed.

- **Bundled server options**: `username=guest,sec=none,vers=3.0,nosharesock,port=445,nobrl` (omitting empty `password=`, which the kernel rejects). Native Windows SMB uses configured credentials with `sec=ntlmssp` and retains server-side byte-range locks.
- **`nosharesock`**: Forces a dedicated TCP connection per mount so mount/unmount/mount cycles cannot wedge on a closed session.
- **`nobrl`**: Disables SMB byte-range locks for `quicksand-smb` (unimplemented); the guest kernel handles locking locally without coordinating with the host or other sandboxes.

## Hot-mounts

```python
handle = await sb.mount("/host/project", "/mnt/project")
```

Hot-mounts reuse the same `quicksand-net` (`10.0.2.100:445`) and SMB server wiring established at boot:

1. Checks the resolved host path against `QUICKSAND_HOME` and active mounts.
2. Registers a new share name in the running SMB server.
3. Sends a native `mount` RPC to the guest via the agent.

Quicksand serializes these steps so concurrent mounts see the same permissions as sequential mounts. No QEMU restart or new flags are needed.

## 9p mounts (macOS / Linux)

```python
UbuntuSandbox(
    network=False,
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
| Works with `network=False` | No (needs a network device) | Yes (uses virtio device, no network) |
| Host dependency | Pure-Python SMB server (bundled) | QEMU built-in (macOS / Linux only) |

CIFS is default because hot-mounting is the common case and works on all host platforms. 9p exists for the `network=False` scenario on macOS and Linux where no network stack is configured at all.
