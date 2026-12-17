# Save and Rollback

*See [Under the Hood: Save and Rollback](../under-the-hood/05-save-and-rollback.md) for how checkpoints and saves work at the QEMU level.*

Quicksand gives agents two kinds of snapshots. **Checkpoints** are for in-session rollback, and **saves** are for persisting to disk.

## Checkpoints (in-session rollback)

A checkpoint captures the entire VM state (RAM, disk, running processes) at a point in time. Reverting snaps the VM back to that exact state.

```python
from quicksand import NetworkPolicy, Sandbox, UbuntuSandbox

async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apt-get update")

    # Checkpoint before doing something risky
    await sb.checkpoint("before-experiment")

    result = await sb.execute("apt-get install -y some-experimental-package")
    if result.exit_code != 0:
        # Something went wrong — roll back everything
        await sb.revert("before-experiment")
        # The VM is now exactly as it was before the install attempt
```

Checkpoints are ephemeral. They live inside the VM's disk image and are lost when the sandbox stops. They're for in-session branching, not for persistence.

You can create multiple checkpoints:

```python
await sb.checkpoint("step-1")
await sb.execute("touch /tmp/first")

await sb.checkpoint("step-2")
await sb.execute("touch /tmp/second")

# Jump back to any checkpoint
await sb.revert("step-1")  # Both files are gone
```

Reverting restores the VM's RAM, disk, and device state completely, including running processes and open local files. The VM continues from the exact point when `checkpoint()` was called.

> **Host state is not rolled back.** `revert()` does not undo writes to host mounts or restore host-side network rules or active connections. Re-apply policy with `await sb.network.update(...)` if you changed it after checkpointing.

## Saves (persist to disk)

A save copies the VM's disk changes to a directory on the host. Unlike checkpoints, saves survive across sessions. The base image is not copied: restoring a save requires the same backing disk, even on another machine.

**Manual save.** The VM keeps running.

```python
async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apt-get update && apt-get install -y python3 git")
    await sb.save("dev-env")
    # VM is still running — you can keep working
    await sb.execute("git clone https://...")
    await sb.save("dev-env-with-repo")
```

**Auto-save on stop:**

```python
async with UbuntuSandbox(network=NetworkPolicy.public(), save="my-env") as sb:
    await sb.execute("apt-get update && apt-get install -y python3")
# Automatically saved to .quicksand/sandboxes/my-env/ on exit
```

**Resume from a save:**

```python
async with Sandbox(image="my-env") as sb:
    result = await sb.execute("python3 --version")
    # Python is still installed
```

Saves only capture disk state (not RAM). The VM boots fresh when loaded from a save, but all installed packages, files, and configuration are preserved.

Saves work with all image sources: OCI container images, local built images, and packaged images.

## Save options

```python
manifest = await sb.save(
    "my-env",
    workspace="/custom/path",    # Parent directory (default: .quicksand/sandboxes/)
    compress=True,               # Compress disk data for smaller saves
    delete_checkpoints=True,     # Delete in-session checkpoints before saving
)
```

`save()` returns a `SaveManifest` with the save's metadata.

By default, `save()` raises an error if there are active checkpoints (because they can't be restored after the save). Pass `delete_checkpoints=True` to clear them first.

## Validating a save

Check if a save directory is valid without loading it:

```python
manifest = Sandbox.validate_save(".quicksand/sandboxes/my-env")
print(manifest.version, manifest.config.image)
```

Validation and restore both check every disk layer in the save. If a layer fails validation, the error identifies the affected file.

## Checkpoint vs save

| | Checkpoint | Save |
|---|---|---|
| What's captured | RAM + disk (entire VM state) | Disk only |
| Persists after stop | No | Yes |
| VM keeps running | Yes | Yes |
| Resume behavior | Exact state (running processes, everything) | Fresh boot (but disk state preserved) |
| Use case | Try something, revert if it fails | Persist progress across sessions |

## Common patterns

**Explore-and-revert:**
```python
await sb.checkpoint("clean")
for approach in approaches:
    result = await sb.execute(approach)
    if result.exit_code == 0:
        break
    await sb.revert("clean")
```

**Progressive saves** (Ubuntu with `network=NetworkPolicy.public()`):
```python
await sb.execute("apt-get update && apt-get install -y build-essential")
await sb.save("base-tools")
await sb.execute("apt-get install -y python3-venv && python3 -m venv /opt/venv")
await sb.save("python-env")
await sb.execute("/opt/venv/bin/pip install -r requirements.txt")
await sb.save("project-ready")
```

**Save before long-running work:**
```python
await sb.save("before-training")
result = await sb.execute("python3 train.py", timeout=3600)
if result.exit_code == 0:
    await sb.save("after-training")
```
