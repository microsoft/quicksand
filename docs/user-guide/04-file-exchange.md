# File Exchange

*See [Under the Hood: File Exchange](../under-the-hood/04-file-exchange.md) for how CIFS and 9p mounts work at the QEMU level.*

All examples below assume:
```python
from quicksand import Mount, UbuntuSandbox
```

## Boot-time mounts

Declare directories to share when creating the sandbox:

```python
async with UbuntuSandbox(
    mounts=[
        Mount("/host/code", "/mnt/code"),
        Mount("/host/data", "/mnt/data", readonly=True),
    ],
) as sb:
    result = await sb.execute("ls /mnt/code")
    await sb.execute("python3 /mnt/code/main.py")
```

Files appear inside the VM at the specified guest path. Changes to non-readonly mounts are visible on both sides immediately.

### Git repositories on CIFS mounts

CIFS mounts present synthesized Unix permissions rather than each host file's
executable bit. As a result, `git status` inside the guest can report mode-only
changes for otherwise unchanged files.

Disable executable-bit comparisons for Git commands against the mounted
repository:

```python
result = await sb.execute("git -c core.filemode=false -C /mnt/code status")
```

The `-c` option applies only to that command; it does not change the host
repository's Git configuration. Content changes are still reported, but
executable-bit changes are ignored.

### File locking on CIFS mounts

File locks (`flock`, SQLite) on a CIFS mount coordinate processes inside that
sandbox only. They do not coordinate with host processes, other sandboxes, or
separate mounts of the same host directory, so avoid concurrent writes to a
shared SQLite database from both the host and the guest.

## Dynamic hot-mounts

Share a directory into an already-running sandbox via `sb.mounts` (supports both persistent `await` and scoped `async with`, or the shorthand `sb.mount()` / `sb.unmount()`):

```python
async with UbuntuSandbox() as sb:
    # Scoped mount — automatically unmounted when exiting the block
    async with sb.mounts.mount("/host/project", "/mnt/project") as handle:
        await sb.execute("ls /mnt/project")
        await sb.execute("echo 'new file' > /mnt/project/output.txt")

    # Or persistent mount / manual unmount
    handle = await sb.mounts.mount("/host/data", "/mnt/data", readonly=True)
    await sb.mounts.unmount(handle)
```

Hot-mounts use the same CIFS file-sharing protocol as boot-time mounts. New shares can be added at any time. No restart is needed.

## Read-only mounts

Prevent the guest from modifying host files:

```python
# Boot-time
Mount("/host/data", "/mnt/data", readonly=True)

# Dynamic
handle = await sb.mounts.mount("/host/data", "/mnt/data", readonly=True)
```

## Mount validation rules

Quicksand resolves host paths, including symlinks, before checking boot-time CIFS and 9p mounts and dynamic CIFS mounts. These rules apply even to read-only mounts:

- **No overlap with `QUICKSAND_HOME`**: you cannot mount `QUICKSAND_HOME` (default `~/.quicksand`), a directory inside it, or a directory that contains it. To share your entire home directory, set `QUICKSAND_HOME` to a directory outside the mount before launching Quicksand.
- **No contradictory nested permissions**: mounting a parent directory writable (`readonly=False`) alongside a read-only (`readonly=True`) child (or mounting the same host directory both writable and read-only) is rejected. Mounting a read-only parent alongside a writable child is allowed.

## Getting files out without mounts

If you just need to read a small file from the guest, `execute()` works:

```python
result = await sb.execute("cat /etc/hostname")
hostname = result.stdout.strip()
```

To write a file into the guest:

```python
await sb.execute("echo 'hello' > /tmp/greeting.txt")
```

For larger file transfers, mounts are more efficient.

## Listing active mounts

```python
for handle in await sb.mounts.list():
    print(f"{handle.host} → {handle.guest} (readonly={handle.readonly})")
```

## 9p mounts (no network)

If you need file sharing with `network=False` (no guest NIC at all), use 9p:

```python
sb = UbuntuSandbox(
    network=False,
    mounts=[Mount("/host/data", "/mnt/data", type="9p")],
)
```

9p mounts are configured at launch time and can't be hot-added. They use a virtual device instead of the network stack. 9p is supported on macOS and Linux only; on Windows, use CIFS (the default).

## Which mount type to use

| | CIFS (default) | 9p |
|---|---|---|
| Hot-mountable | Yes | No (boot-time only) |
| Works with `network=False` | No | Yes |
| Works with any `NetworkPolicy` | Yes | Yes |
| Platforms | macOS, Linux, Windows | macOS, Linux |
| Mechanism | Network file share | Virtual device |
