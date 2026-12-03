# Docker & OCI Images

Quicksand lets you boot any OCI or Docker container image in a real hardware-isolated Linux VM on macOS, Windows, or Linux. Install directly from PyPI. **No Docker daemon and no root required.**

Quicksand runs unmodified container filesystems from Docker Hub, GHCR, MCR, ECR, or any OCI registry on top of a shared Linux kernel (`quicksand-kernel`) and minimal initramfs (`quicksand-init` + static guest agent). Because the kernel, init, and guest agent live outside the root disk, you don't need Docker installed, you don't need root privileges, you don't need to modify your images, and even minimal, distroless, or `scratch` containers boot cleanly.

## Boot Any Registry Image Without Docker or Root

Install Quicksand directly from PyPI (bundled QEMU and `quicksand-kernel` are included by default):

```bash
pip install quick-sandbox
```

Prefix an OCI image reference with `docker://` when passing it to `Sandbox` or `quicksand run`:

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="docker://python:3.12-slim") as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)  # Python 3.12.x

asyncio.run(main())
```

Or launch an interactive shell from the CLI:

```bash
quicksand run docker://alpine:3.23
```

### What happens on boot

On the first launch of a registry image, Quicksand:

1. Pulls the OCI manifest and layers over HTTPS directly from the registry (Docker Hub, GHCR, MCR, ECR, or any OCI Distribution v2 registry). It selects the matching `linux/amd64` or `linux/arm64` variant automatically.
2. Merges layers and OCI whiteouts in pure Python (without extracting onto the host filesystem).
3. Boots a brief one-shot `quicksand-kernel` VM to format and populate a sparse ext4 `image.qcow2` disk.
4. Caches the resulting image under `~/.quicksand/cache/oci/`.

Subsequent launches reuse the cached disk with copy-on-write overlays. For `python:3.12-slim`, a cold launch (including pull and disk creation) takes ~1.8s and warm boots take ~0.6s with hardware acceleration.

### Supported references

| Reference | Registry & Repository |
|-----------|-----------------------|
| `docker://alpine:3.23` | Docker Hub `library/alpine:3.23` |
| `docker://python:3.12-slim` | Docker Hub `library/python:3.12-slim` |
| `docker://ghcr.io/org/app:v1` | GitHub Container Registry |
| `docker://mcr.microsoft.com/dotnet/runtime:8.0` | Microsoft Container Registry |
| `docker://alpine@sha256:...` | Digest-pinned (zero network calls once cached) |

::: tip Offline and deterministic runs
Pinning a manifest digest (`docker://alpine@sha256:...`) skips registry checks completely once the image is in `~/.quicksand/cache/oci/`. For tag references, if the registry cannot be reached, Quicksand falls back to the last cached digest for that tag.
:::

### Private registries

If `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`) contains `auths` credentials for a registry, Quicksand reads them automatically when authenticating against private repositories. Credential helpers (`credsStore` / `credHelpers`) are not invoked. Static `auth` entries and public registries work out of the box.

### Minimal, distroless, and `scratch` images

Container images do not need a shell, init system, `sudo`, or guest utilities:

- **Direct argv execution**: pass a `list[str]` to `execute()` to run binaries directly without `/bin/sh`:
  ```python
  async with Sandbox(image="docker://gcr.io/distroless/python3-debian12") as sb:
      result = await sb.execute(["/usr/bin/python3", "-c", "print(2 + 2)"])
      print(result.stdout)  # 4
  ```
- **Image metadata (`ENV` and `WORKDIR`)**: OCI `ENV` entries and `WORKDIR` are imported automatically into every `execute()` call and exposed on `sb.image_config`.
- **Mounts, disk resize, and saves**: host mounts (`9p` and `cifs`), disk resizing (`disk_size`), checkpoints, and `save()`/`Sandbox(save=...)` work natively through kernel syscalls in the guest agent. No guest `mount` or `resize2fs` binary is required.

### Pre-pulling from Python

To pull and cache an OCI image ahead of time (or inspect parsed references), use the helpers exported from `quicksand`:

```python
from quicksand import is_oci_ref, parse_oci_ref, pull_oci_image

ref = parse_oci_ref("docker://python:3.12-slim")
print(ref.registry, ref.repository, ref.tag)

image_dir = pull_oci_image("docker://python:3.12-slim")
```

## Build from a Local Dockerfile

When you need custom packages or files baked into an image from a local `Dockerfile` (or a local Docker image not pushed to a registry), install the dev extra and use `quicksand dev build-image`:

```bash
pip install 'quick-sandbox[dev]'
```

`quicksand dev build-image` uses Docker on the host to build or export the rootfs into a pristine Quicksand image booted by `quicksand-kernel`:

```bash
# Build from a Dockerfile and register locally as "my-app"
quicksand dev build-image ./Dockerfile --name my-app

# Or export an image from your local Docker daemon
quicksand dev build-image my-local-image:latest --name my-app
```

Boot it by name from Python or the CLI:

```python
async with Sandbox(image="my-app") as sb:
    result = await sb.execute("uname -a")
```

```bash
quicksand run my-app
```

Local images are stored in `~/.quicksand/images/<name>/` (or `<workspace>/.quicksand/images/<name>/` with `--workspace`). List or remove them with `quicksand list` and `quicksand clean <name>`.

## Portable Single-File Archives (`.qsi`)

To share a built image across machines, commit it as a release artifact, or ship it into CI without a registry or Python wheel, bundle it into a single-file `.qsi` archive:

```bash
# Build directly to a .qsi file
quicksand dev build-image ./Dockerfile -o app.qsi

# Or export an existing local image
quicksand dev export-image my-app -o app.qsi
```

Pass the `.qsi` file path directly to `Sandbox` or `quicksand run`:

```python
async with Sandbox(image="./app.qsi") as sb:
    result = await sb.execute("python3 --version")
```

```bash
quicksand run ./app.qsi
```

On first boot, Quicksand validates and unpacks the archive once into `~/.quicksand/cache/qsi/<sha256>/`, then boots from that cached copy with copy-on-write overlays.

Python helpers are also exported for packaging and inspection:

```python
from quicksand import inspect_qsi, is_qsi_path, pack_qsi, unpack_qsi

manifest = inspect_qsi("./app.qsi")
print(manifest.name, manifest.arch, manifest.config.env)
```

## Distributing Images as Python Packages

To publish a reusable image as a pip-installable package discovered automatically via entry points, scaffold one with:

```bash
quicksand dev scaffold quicksand-mylinux --from ubuntu:24.04
```

See [Creating Images](/contributor-guide/01-creating-images) for the full packaging workflow.

---

For protocol, caching, and ext4 conversion internals, see [Docker & OCI Images: Under the Hood](/under-the-hood/docker-images).
