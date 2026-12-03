# Docker & OCI Images: Under the Hood

How Quicksand pulls OCI container images without Docker, converts layers into ext4 disk images via a one-shot VM, caches `.qsi` archives, and resolves image references.

## Why Container Images Boot Unmodified

Traditional VM tools bake a Linux kernel, initramfs, `systemd`/OpenRC, and an agent service into every guest image. Quicksand separates the boot runtime from the guest root filesystem:

```
┌──────────────────────────────────────────────────────────┐
│  quicksand-kernel (~15 MB wheel, shared by all images)   │
│  • Linux kernel (Alpine linux-virt)                      │
│  • Initramfs: quicksand-init + static guest agent        │
│    + /sbin/mke2fs + virtio/ext4/9p/cifs/desktop modules  │
└───────────────────────────┬──────────────────────────────┘
                            │ boots
┌───────────────────────────▼──────────────────────────────┐
│  Pristine rootfs (image.qcow2, ext4)                     │
│  • Unmodified container filesystem (OCI, Dockerfile,     │
│    .qsi, or packaged quicksand-* wheel)                  │
│  • No kernel, no init system, no agent required          │
└──────────────────────────────────────────────────────────┘
```

At boot, `quicksand-init` mounts `/dev/vda`, stages the static guest agent and on-demand `modprobe` helper into a tmpfs at `/run/quicksand`, pivots into the container rootfs, and runs the agent as a child of PID 1. Because mounts (`mount(2)`), filesystem resize (`EXT4_IOC_RESIZE_FS`), disk sync (`syncfs`), and direct argv execution (`execve`) all run inside the static musl agent, even `scratch` or distroless images work with full sandbox features.

## Zero-Docker `docker://` Pull Pipeline

Implemented in `packages/quicksand-core/quicksand_core/qemu/oci.py`:

```mermaid
flowchart LR
    A["docker://python:3.12-slim"] --> B["OCI Distribution v2\n(httpx + Bearer auth)"]
    B --> C["Verify SHA-256 blobs\nin cache/oci/blobs/"]
    C --> D["Pure-Python layer\nmerger + whiteouts"]
    D --> E["One-shot VM\n(quicksand.mkfs=1)"]
    E --> F["cache/oci/images/<digest>/\nimage.qcow2 + manifest.json"]
```

### 1. Registry fetch and authentication

- `parse_oci_ref()` normalizes shorthand names following Docker rules (`docker://alpine:3.23` → `registry-1.docker.io/library/alpine:3.23`).
- Requests OCI image indexes (`application/vnd.oci.image.index.v1+json`) and Docker manifest lists (`application/vnd.docker.distribution.manifest.list.v2+json`), selecting the matching `linux/amd64` or `linux/arm64` manifest.
- Handles `WWW-Authenticate: Bearer` token exchange automatically, including optional basic auth from `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`).
- Verifies every downloaded config and layer blob against its declared SHA-256 digest before moving it atomically into `~/.quicksand/cache/oci/blobs/sha256/`.

### 2. Pure-Python layer merge

Instead of unpacking container layers onto the host filesystem (which breaks on case-insensitive macOS/Windows filesystems, device nodes, symlinks, and root ownership), Quicksand merges layers directly in memory/temp tar streams:

- Supports gzip, zstd, and uncompressed tar layers.
- Applies OCI whiteout files (`.wh.<name>`) and opaque directory markers (`.wh..wh..opq`) in layer order.
- Preserves permissions, numeric UID/GID ownership, symlinks, and hardlinks.
- Enforces safety limits on total entry count and uncompressed size (defense against tar bombs).
- Extracts container `Env`, `WorkingDir`, `Entrypoint`, `Cmd`, and `User` into `ImageConfig`.

### 3. Ephemeral `quicksand.mkfs=1` ext4 builder VM

To produce a real ext4 filesystem on macOS, Linux, and Windows without Docker or `root`:

1. Quicksand creates a sparse blank `image.qcow2` sized to the merged tar payload plus headroom (minimum 256 MiB, aligned to 64 MiB).
2. It launches a one-shot QEMU VM using `quicksand-kernel` with:
   - `drive0`: the blank `image.qcow2`
   - `drive1`: the merged PAX tar stream attached as a read-only raw virtio-blk device
   - Kernel command line: `quicksand.mkfs=1 quicksand.tar_bytes=<N> quicksand.inodes=<M>`
3. Inside the VM, `quicksand-init` sees `quicksand.mkfs=1`, formats `/dev/vda` with the bundled `/sbin/mke2fs`, mounts it, streams the tar from `/dev/vdb` directly into the ext4 filesystem, unmounts cleanly, and powers off.

Because this runs under native hardware acceleration (`HVF`/`KVM`/`WHPX`), formatting and extracting a typical Python slim image completes in under a second.

### 4. Content-addressed OCI cache

```
~/.quicksand/cache/oci/
├── blobs/sha256/<hex>           # Shared compressed layer & config blobs
├── images/<manifest-digest>/    # Built pristine image directory
│   ├── image.qcow2
│   ├── manifest.json            # LocalImageManifest + OCI ImageConfig
│   └── .complete                # Atomic completion marker
└── tags/<registry>/<repo>/<tag> # Last resolved digest for offline fallback
```

- Digest-pinned refs (`@sha256:...`) hit `images/<digest>/` directly with zero network calls.
- Tag refs check the manifest digest with the registry and fall back to the recorded digest in `tags/` on network errors.

## Portable `.qsi` Archives

Implemented in `packages/quicksand-core/quicksand_core/qemu/qsi.py`:

A `.qsi` file is an uncompressed (`ZIP_STORED`, ZIP64) archive containing a strict allowlist of flat top-level files:

| Member | Required | Description |
|--------|----------|-------------|
| `manifest.json` | Yes | Validated `LocalImageManifest` (schema version, arch, `ImageConfig`) |
| `image.qcow2` | Yes | Pristine ext4 root disk |
| `image.kernel` | No | Optional custom kernel (omitted when using `quicksand-kernel`) |
| `image.initrd` | No | Optional custom initrd (omitted when using `quicksand-kernel`) |

`unpack_qsi()` validates every member before extraction (rejecting subdirectories, symlinks/non-regular modes, duplicate members, compressed entries, and manifests exceeding size or version caps), computes the archive's SHA-256, and unpacks atomically into `~/.quicksand/cache/qsi/<sha256>/`. Subsequent runs reuse the cached directory without re-extracting.

## Image Resolution Order

When `Sandbox(image=...)` resolves an image in `packages/quicksand-core/quicksand_core/qemu/image_resolver.py`, it checks sources in this order:

| Priority | Form / Location | Description |
|----------|----------------|-------------|
| 0 | `docker://...` | Pulls/reuses OCI image via `pull_oci_image()` under `~/.quicksand/cache/oci/` |
| 1 | Existing path on disk | `.qsi` archive, save directory, or local image directory |
| 2 | `$CWD/.quicksand/sandboxes/<name>/` | Workspace-local saved sandbox |
| 3 | `~/.quicksand/sandboxes/<name>/` | Global saved sandbox |
| 4 | `$CWD/.quicksand/images/<name>/` | Workspace-local built image |
| 5 | `~/.quicksand/images/<name>/` | Global built image (`quicksand dev build-image`) |
| 6 | `quicksand.images` entry points | Installed Python image packages (`quicksand-alpine`, `quicksand-ubuntu`, etc.) |
