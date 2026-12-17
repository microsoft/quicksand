# Docker & OCI Images

*See [Under the Hood: Docker & OCI Images](../under-the-hood/docker-images.md) for how OCI layers are pulled, merged, converted to ext4, and cached.*

Quicksand lets your Python app or AI agent boot any Docker or OCI container image in a hardware-isolated Linux VM on macOS, Windows, or Linux. Add `quick-sandbox` as a Python dependency and your users never need Docker Desktop, a daemon, WSL2, or root privileges to run your container images.

Pull and boot container images directly from Docker Hub, GHCR, MCR, ECR, or any OCI registry (including minimal, distroless, and `scratch` images) without modifying them.

## Boot Any Registry Image Without Docker or Root Privileges

Add Quicksand as a dependency:

```bash
uv add quick-sandbox  # or: pip install quick-sandbox
```

Pass any OCI image reference to `Sandbox` or `quicksand run`:

```python
import asyncio
from quicksand import Sandbox

async def main():
    async with Sandbox(image="python:3.12-slim") as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)  # Python 3.12.x

asyncio.run(main())
```

### Running from the terminal with `uvx`

With `uv` installed, use `uvx quick-sandbox run [OPTIONS] IMAGE [COMMAND ...]`.
Put Quicksand options **before the image**. Everything after the image is the
guest command and its arguments. If you installed the package, `quick-sandbox`
and `quicksand` invoke the same CLI.

```bash
# Run a one-shot command (clean stdout, exits with the guest exit code)
uvx quick-sandbox run python:3.12-slim python3 --version

# Mount the current directory, set env vars, workdir, and user
uvx quick-sandbox run -v .:/work -w /work -e MODE=ci -u 1000:1000 python:3.12-slim python3 -m unittest

# Pipe stdin into a container or run a distroless image directly
echo "hello" | uvx quick-sandbox run alpine:3.23 cat
uvx quick-sandbox run gcr.io/distroless/python3-debian12 /usr/bin/python3 -c "print(2 + 2)"

# Open a prompt that runs each line in a fresh /bin/sh
uvx quick-sandbox run alpine:3.23
```

One-shot commands run directly without a shell. They read piped or redirected
stdin, keep stdout clean for pipelines, and return the guest process's exit
code. For shell syntax, pass a shell explicitly, for example
`uvx quick-sandbox run alpine:3.23 sh -c 'pwd && ls'`.

Omitting the command opens a prompt instead of running the image's `ENTRYPOINT`
or `CMD`. Both modes support `-e KEY=VALUE` (or `-e KEY` to copy a host variable
if set), `-w DIR`, `-u USER[:GROUP]`, and `--timeout SECONDS` (default: 86,400
per command). Guest outbound access is blocked by default. Use `--egress public`
or `--egress pypi.org` before the image to allow it.

### Caching and startup speed

Quicksand stores local builds, cached images and named saves under `QUICKSAND_HOME` (default `~/.quicksand`). It never searches the working directory for an image or save by name.

A local build is an image registered with [`quicksand dev build-image`](#build-from-a-local-dockerfile). Neither `quicksand run` nor `quicksand pull` searches the Docker daemon's image store.

On the first registry pull, Quicksand downloads the matching `linux/amd64` or `linux/arm64` variant and caches it under `$QUICKSAND_HOME/cache/oci/`. For `python:3.12-slim`, a cold launch takes ~1.8s and warm boots take ~0.6s with hardware acceleration.

### Pull policies

| `Sandbox(pull=...)` | `quicksand run` | Behavior |
|---|---|---|
| `PullPolicy.Missing` (default) | `--pull=missing` | Prefer a matching local build, then a cached image. Pull only if missing. |
| `PullPolicy.Always` | `--pull=always` | Skip named builds and check the registry or package index. Reuse the disk if unchanged. A failed refresh stops the launch. |
| `PullPolicy.Never` | `--pull=never` | Use only a local build, installed package or cached image. Fail without contacting the registry or index if none matches. |

```python
from quicksand import PullPolicy, Sandbox

async with Sandbox(image="python:3.12-slim", pull=PullPolicy.Always) as sb:
    result = await sb.execute("python3 --version")
```

```bash
quicksand run --pull=never python:3.12-slim python3 --version
```

For `pypi://` references without an explicit index, the default and `never` policies prefer a matching installed image package before checking the wheel cache. Explicit filesystem paths and [saved sandboxes](05-save-and-rollback.md) always use local files, regardless of the policy.

### Supported references

| Reference | Source |
|-----------|--------|
| `alpine` | Local build named `alpine`, otherwise Docker Hub `library/alpine:latest` |
| `alpine:3.23` | Docker Hub `library/alpine:3.23` |
| `python:3.12-slim` | Docker Hub `library/python:3.12-slim` |
| `ghcr.io/org/app:v1` | GitHub Container Registry |
| `mcr.microsoft.com/dotnet/runtime:8.0` | Microsoft Container Registry |
| `alpine@sha256:...` | Digest-pinned OCI image |
| `oci://alpine` / `docker://alpine` | OCI reference that bypasses a same-named local build but still uses the OCI cache |
| `./my-app` | Explicit path to a local image or save directory |
| `pypi://quicksand-alpine` | PyPI image package, cached in `$QUICKSAND_HOME/cache/pypi/` |
| `pypi://quicksand-alpine==0.11.1` | Version-pinned PyPI image package |
| `pypi://my-index.example.com/simple/my-img==1.0.0` | Custom PEP 503 index (HTTPS by default; HTTP for loopback) |

::: tip Offline and deterministic runs
Pin a manifest digest (`alpine@sha256:...`) or PyPI version (`pypi://quicksand-alpine==0.11.1`) to select a specific image. Pre-pull it for the target architecture, then use `--pull=never` to require a local copy.
:::

### Private registries

If `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`) contains `auths` credentials for a registry, Quicksand reads them automatically when authenticating against private repositories. Credential helpers (`credsStore` / `credHelpers`) are not invoked. Static `auth` entries and public registries work out of the box.

### Minimal, distroless, and `scratch` images

Container images do not need a shell, init system, `sudo`, or guest utilities:

- **Direct argv execution**: pass a `list[str]` to `execute()` to run binaries directly without `/bin/sh`:
  ```python
  async with Sandbox(image="gcr.io/distroless/python3-debian12") as sb:
      result = await sb.execute(["/usr/bin/python3", "-c", "print(2 + 2)"])
      print(result.stdout)  # 4
  ```
- **Image metadata**: `env=` overrides individual image `ENV` values. Unless you set `cwd=`, commands start in the image's `WORKDIR` or, with `user=`, the selected user's home. The image's `USER` is available on `sb.image_config` but is not applied automatically.
- **Mounts, disk resize, and saves**: host mounts (`cifs`, plus `9p` on macOS/Linux), disk resizing (`disk_size`), `checkpoint()`, and `save()` work out of the box even without `mount`, `resize2fs`, or other guest utilities.

### Pre-pulling from the CLI or Python

Pre-pull and cache OCI or PyPI images ahead of time without booting them. Unlike a default launch, `quicksand pull` checks the remote source for tags and unpinned packages. It does not replace same-named local builds. Use `--force` to rebuild a cached OCI disk or download a PyPI wheel again even if the remote image is unchanged.

```bash
quicksand pull python:3.12-slim
quicksand pull pypi://quicksand-alpine
quicksand pull pypi://my-index.example.com/simple/my-img==1.0.0
```

Or from Python with helpers from `quicksand`:

```python
from quicksand import parse_oci_ref, parse_pypi_ref, pull_oci_image, pull_pypi_image

ref = parse_oci_ref("python:3.12-slim")
print(ref.registry, ref.repository, ref.tag)

image_dir = pull_oci_image("python:3.12-slim")
pypi_dir = pull_pypi_image("pypi://quicksand-alpine")
```

Both helpers are synchronous and default to the behavior of `quicksand pull`. Pass `policy=PullPolicy.Missing`, `policy=PullPolicy.Always`, or `policy=PullPolicy.Never` to control use of the cache for that source. These helpers do not look up named builds or installed packages.

To cancel a pull, pass a `threading.Event` as
`cancel_event=` and set it from another thread. When the pull observes the
request, it raises `quicksand_core.qemu.oci.PullCancelledError`, a subclass of
`RuntimeError`.

## Build from a Local Dockerfile

When you need custom packages or files baked into an image from a local `Dockerfile` (or a local Docker image not pushed to a registry), install the dev extra and use `quicksand dev build-image`:

```bash
uv add --dev 'quick-sandbox[dev]'  # or: pip install 'quick-sandbox[dev]'
```

`quicksand dev build-image` uses Docker on the host to build a Dockerfile or export a local Docker image for Quicksand:

```bash
# Build from a Dockerfile and register locally as "my-app"
quicksand dev build-image ./Dockerfile --name my-app

# Or export an image from your local Docker daemon
quicksand dev build-image my-local-image:latest --name my-app
```

Boot the local build by name from Python or the CLI:

```python
async with Sandbox(image="my-app") as sb:
    result = await sb.execute("uname -a")
```

```bash
quicksand run my-app
```

Local builds are stored in `$QUICKSAND_HOME/images/<name>/`. List them with `quicksand list`. `quicksand clean <name>` removes a named build or save. If both match, use `quicksand clean --all <name>` to remove both. With no name, `quicksand clean` removes managed images, saves and image caches.

If you pass `--workspace`, launch the result by its explicit path instead, for example `quicksand run ./project/.quicksand/images/my-app`.

## Distributing Images with Your Python Package

When you are building a Python tool, library, or AI agent that depends on a container image, Quicksand supports three distribution patterns so your end users never have to install Docker:

1. **Pull an OCI image on demand (default).** Depend on `quick-sandbox` and pass a registry reference to `Sandbox(image=...)`. Works with any public or private registry and avoids PyPI's 100 MB wheel limit (up to 16 GiB uncompressed). Pin a manifest digest (`@sha256:...`) for deterministic runs and offline reuse after first pull.
2. **Ship a thin wrapper wheel pinned to your OCI image.** Publish a small pure-Python package exporting a `Sandbox` subclass pinned to your multi-arch OCI tag (the same pattern used by `quicksand-agent` and `quicksand-ubuntu-desktop`). Your users install a normal Python package and get a versioned Python API without the 100 MB PyPI wheel ceiling.
3. **Bundle the disk image in a PyPI wheel.** Package a Dockerfile directly as a PyPI wheel (up to 100 MB, like `quicksand-alpine` and `quicksand-ubuntu`) when you want:
   - **Offline first boot:** the wheel ships a ready-to-boot disk image, skipping the initial registry pull.
   - **Lockfile pinning:** declare the VM image in `pyproject.toml` and `uv.lock` like any other Python dependency.
   - **A custom Python API:** ship a `Sandbox` subclass versioned with the image.

To scaffold a publishable image package:

```bash
quicksand dev scaffold quicksand-mylinux --from ubuntu:24.04
```

See [Creating Images](../contributor-guide/01-creating-images.md) for the full packaging workflow.
