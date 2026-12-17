# Save and Rollback: Under the Hood

Companion to [Save and Rollback](../user-guide/05-save-and-rollback.md).

## qcow2 overlay chain

Every sandbox runs on a copy-on-write overlay, never the base image directly.

```
base image (read-only)         overlay (read-write)
arm64/image.qcow2       ←──    overlay-1234.qcow2
```

The overlay starts empty. Reads fall through to the base. Writes go to the overlay. This is why sandbox creation is instant. No disk copying is needed.

The drive flags that enable this:

```bash
-drive file=overlay.qcow2,format=qcow2,if=none,id=drive0,cache=writethrough,discard=unmap,detect-zeroes=unmap
```

| Flag | Purpose |
|---|---|
| `cache=writethrough` | Writes go to disk immediately — safe for snapshots |
| `discard=unmap` | Guest TRIM commands free qcow2 clusters, keeping overlays small |
| `detect-zeroes=unmap` | Writing zeroes is treated as a discard — also shrinks overlays |

## Checkpoints

```python
await sb.checkpoint("before-experiment")
```

Sends a QMP command through the QEMU Machine Protocol (a JSON-RPC channel on a localhost TCP port):

```bash
# QEMU is started with:
-qmp tcp:127.0.0.1:4444,server,nowait
```

```json
{"execute": "human-monitor-command", "arguments": {"command-line": "savevm before-experiment"}}
```

`savevm` captures the entire VM state (RAM contents, CPU registers, device state, and a disk snapshot) into the qcow2 file. The VM keeps running.

## Revert

```python
await sb.revert("before-experiment")
```

```json
{"execute": "human-monitor-command", "arguments": {"command-line": "loadvm before-experiment"}}
```

`loadvm` restores the QEMU VM (RAM, CPU registers, disk, and device state) to the exact point when `savevm` was called: running processes and open local files snap back, and execution resumes from there.

Host-side `quicksand-net` state (policy rules, ingress listeners, and open sockets) lives outside QEMU and does not roll back — re-apply `sb.network.update(...)` after reverting if policy changed since the checkpoint.

## Saves

```python
await sb.save("dev-env")
```

Saves use a different mechanism. QMP `blockdev-snapshot-sync` pivots the overlay chain without pausing the VM.

**Step 1: Flush guest and host buffers**

Quicksand invokes the guest agent's native `sync` and `fstrim` RPCs (`sync(2)` and `FITRIM` ioctl directly, requiring no guest binaries), then flushes QEMU's drive cache:

```json
{"execute": "human-monitor-command", "arguments": {"command-line": "qemu-io drive0 \"flush\""}}
```

**Step 2: Atomic overlay pivot**

```json
{"execute": "blockdev-snapshot-sync", "arguments": {"device": "drive0", "snapshot-file": "/tmp/new-overlay.qcow2", "format": "qcow2", "mode": "absolute-paths"}}
```

This tells QEMU to start writing to a new overlay. The old one is now frozen. The VM never pauses. New writes go to the new overlay while the old one is copied to the save directory.

```
Before pivot:
  base.qcow2  ←  overlay-old.qcow2 (active, being written to)

After pivot:
  base.qcow2  ←  overlay-old.qcow2 (frozen)  ←  overlay-new.qcow2 (active)
```

**Step 3: Write to save directory (Save Format v8)**

The frozen overlay chain is copied bottom-to-top to `$QUICKSAND_HOME/sandboxes/dev-env/overlays/` (`0.qcow2`, `1.qcow2`, ...) alongside a `manifest.json` (`version: 8`, `config`, `arch`, `base_sha256`, `base_source`, `base_path`). An explicit save path or `workspace` changes the [destination](../user-guide/05-save-and-rollback.md#save-options).

On restore, Quicksand checks each overlay and requires a backing disk matching `base_sha256`. It migrates legacy v7 network settings, but cannot restore a save without a recorded digest. It then validates private copies of the overlays and updates stale backing paths with `qemu-img rebase -u` without modifying the original save.

## Checkpoints vs saves at the QEMU level

| | Checkpoint (`savevm`) | Save (`blockdev-snapshot-sync`) |
|---|---|---|
| What's captured | RAM + disk + device state | Disk only |
| Where it lives | Inside the qcow2 file | Separate directory on host |
| VM pauses | Briefly (< 1s) | Never |
| Survives VM stop | No | Yes |
| QEMU mechanism | Internal snapshot | Overlay pivot |
