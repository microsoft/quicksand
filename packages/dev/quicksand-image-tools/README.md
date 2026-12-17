# Quicksand Image Tools

This package provides development tools for building custom VM images from Dockerfiles and scaffolding publishable image packages for the [quicksand](https://github.com/microsoft/quicksand) agent harness.

> **Just want to boot an existing registry image?** You don't need this package or Docker. Install `quick-sandbox` and pass `Sandbox(image="python:3.12-slim")`. Use `quicksand-image-tools` to export an unpublished Docker image, build a local `Dockerfile`, or author a PyPI image package.

## Installation

```bash
pip install 'quick-sandbox[dev]'
```

Image-building commands require Docker (ext4/qcow2 conversion runs inside Docker); `quicksand dev scaffold` requires neither Docker nor QEMU. QEMU (bundled in `quick-sandbox`, or system QEMU) is only required to boot images.

## Build from a Docker image or Dockerfile

The simplest way to get a custom image is to start from any Docker image or Dockerfile. The tool exports its root filesystem unmodified to a qcow2 disk under `$QUICKSAND_HOME/images/<name>/` (default `~/.quicksand/images/<name>/`) to boot with the shared `quicksand-kernel` package.

```bash
# From a Docker tag
quicksand dev build-image python:3.12 --name py312

# From a Dockerfile whose FROM can be anything
quicksand dev build-image ./Dockerfile --name my-tool
```

`quicksand-image-tools build-image SOURCE --name NAME` is the same command on this package's own CLI.

Launch the result by name. By default, a named build takes precedence over a same-named OCI image. Use `oci://py312` to bypass the build but allow the OCI cache, or `quicksand run --pull=always py312` to check the registry.

```python
from quicksand import Sandbox

async with Sandbox(image="py312", memory="2G") as sb:
    result = await sb.execute("python --version")
```

```bash
quicksand run py312
quicksand list            # shows local images
quicksand clean py312     # removes one
```

Options:

| Flag | Meaning |
|------|---------|
| `--platform linux/amd64` | Select a platform instead of using the architecture Docker resolves. Booting a foreign-arch image requires matching target-arch `quicksand-kernel` artifacts (or copying the resolved directory with `cp -rL` to a matching host). |
| `--rebuild` | Pull and rebuild even when the cached image ID matches (for example, when a tag has moved). Saves from an earlier build are rejected on restore rather than attached to the new disk. |
| `--workspace DIR` | Store under `DIR/.quicksand/images/` instead of `$QUICKSAND_HOME/images/`. Launch by explicit path, e.g. `quicksand run ./project/.quicksand/images/py312`. |

Any container image works, including Alpine, Ubuntu, Debian, distroless, and `scratch`:

- **Image metadata (`sb.image_config`)**: The manifest records `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD`. `execute()` applies `ENV` and defaults to `WORKDIR` unless you select a user, in which case it defaults to that user's home. An explicit `cwd=` takes precedence.
- **User switching**: `USER` is recorded rather than applied automatically; pass `user=sb.image_config.user` (username, numeric UID, `user:group`, or `uid:gid`) to `execute()` to drop privileges.
- **No guest tooling required**: The guest agent in `quicksand-kernel` mounts shares, grows the root filesystem (`disk_size`), and flushes disks (`save()`) via syscalls — no `sudo`, `mount`, or `resize2fs` needed inside the image.
- **Shell-less images**: Images without `/bin/sh` run commands via argv lists, e.g. `execute(["/usr/bin/python3", "-c", "..."])`.

Each stored image is a directory:

```
$QUICKSAND_HOME/images/py312/
├── manifest.json     # name, source, Docker image ID, architecture, config, kernel provider
└── image.qcow2       # root filesystem
```

## Scaffold an image package

To author a publishable image package, scaffold a starter package:

```bash
quicksand dev scaffold quicksand-mylinux --from ubuntu:24.04
# or: quicksand-image-tools package init quicksand-mylinux --from ubuntu:24.04
```

Customize the generated `Dockerfile` and build with `uv build`, or build a raw qcow2 directly:

```bash
quicksand-image-tools build-image ./quicksand-mylinux/quicksand_mylinux/docker/Dockerfile -o mylinux.qcow2
```

The raw qcow2 is written to `-o`. This mode does not write a `manifest.json` or register the image by name, so pass `--name` instead of `-o` when you want to launch it with `Sandbox(image=...)`.

## Python API

```python
import asyncio
from quicksand_image_tools import build_image_from_docker
from quicksand import Sandbox

async def main():
    # Build python:3.12 as a pristine image and store it as "py312"
    build_image_from_docker("python:3.12", "py312")

    async with Sandbox(image="py312") as sb:
        result = await sb.execute("python --version")
        print(result.stdout)

asyncio.run(main())
```

Use `build_image()` for a raw qcow2 rather than a named image. Pass `manifest_path` to write a separate manifest.

## CLI Reference

### `quicksand-image-tools build-image <source> --name <name> [--platform P] [--rebuild] [--workspace DIR]`

Convert a Docker image reference or a Dockerfile into a local pristine quicksand image. Also available as `quicksand dev build-image`.

### `quicksand-image-tools build-image <dockerfile> [-o output.qcow2] [--cache-dir dir] [--platform P] [--rebuild]`

Raw mode. Without `-o`, the qcow2 file is written to the image cache. Use `--rebuild` to bypass a cache hit.

### `quicksand-image-tools package init <name> [--from IMAGE] [-o DIR]`

Scaffold a publishable pristine image package (`pyproject.toml`, `__init__.py`, `docker/Dockerfile`). Also available as `quicksand dev scaffold`.

## Python API Reference

### `build_image_from_docker(source, name, *, workspace=None, platform=None, rebuild=False, log=None)`

Build a local pristine image from a Docker reference or Dockerfile path.

- `source`: Docker image reference (`python:3.12`) or path to a Dockerfile
- `name`: Name to store the image under
- `workspace`: Optional directory for an explicit `.quicksand/images/` store instead of the managed store
- `platform`: Docker platform such as `linux/amd64`
- `rebuild`: Force a pull and rebuild
- `log`: Optional logger for progress output

Returns the `Path` to the image directory.

### `build_image(dockerfile, output_path=None, cache_dir=None, force=False, log=None, *, platform=None, pull=None, no_cache=None, manifest_path=None, extra_context_files=None, forward_python_indexes=False, min_fs_size_mb=None, snapshot_dir=None)`

Build a pristine VM image from a standard Dockerfile.

- `dockerfile`: Path to a Dockerfile
- `output_path`: Where to save the qcow2 image (default: cached by hash)
- `cache_dir`: Cache directory (default: `~/.cache/quicksand/images/`)
- `force`: Rebuild the qcow2 even on a cache hit (also enabled by `QUICKSAND_REBUILD_IMAGES=1`)
- `log`: Optional logger for progress output
- `platform`: Docker platform such as `linux/amd64` (defaults to `DOCKER_DEFAULT_PLATFORM` or the host platform)
- `pull`: Whether to pass `--pull` to `docker build` (defaults to `force`)
- `no_cache`: Whether to pass `--no-cache` to `docker build` (defaults to `True` when `force` or `forward_python_indexes` is set, or when the Dockerfile mounts the `python_indexes` secret)
- `manifest_path`: Optional path to write `manifest.json` with `arch`, OCI `config`, and `image_sha256`
- `extra_context_files`: Optional mapping of relative paths to bytes injected into the staged build context
- `forward_python_indexes`: Forward host `PIP_*`/`UV_*` index env vars via a BuildKit secret (`id=python_indexes`)
- `min_fs_size_mb`: Minimum ext4 rootfs size in MiB, with a 1 GiB floor
- `snapshot_dir`: Also stage the disk and any requested manifest in a separate directory while holding the output lock

Returns the `Path` to the built qcow2 image.

### `scaffold(name, *, base_image="ubuntu:24.04", output_dir=None)`

Create a starter image package and return its directory (default: `./<name>`). The destination must be empty or not yet exist.

### `get_agent_source_dir()`

Returns the `Path` to the Rust guest-agent and `quicksand-init` crate (`quicksand-guest-agent/`), used by `quicksand-kernel` during initramfs builds.

## How It Works

- **Export**: Uses a matching image from the local Docker daemon, pulls it if missing, or builds your Dockerfile. It converts the unmodified container filesystem to a `qcow2` disk.
- **Manifest**: Named exports (`quicksand dev build-image --name ...` / `build_image_from_docker()`) write a local-store `manifest.json` with Docker config (`ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, `CMD`) and `kernel: "quicksand-kernel"`. Raw `build_image()` writes a manifest only when `manifest_path=` is passed (recording `arch` and OCI `config`).
- **Boot**: `quicksand-kernel` supplies the Linux kernel, `quicksand-init`, guest agent, and on-demand modules outside the root disk.

## Requirements

- Docker must be installed and running to build images (ext4/qcow2 conversion runs inside Docker — no host QEMU required to build or scaffold)
- Named builds (`--name`) also require `quicksand-kernel`, included with `quick-sandbox[dev]`
- Host QEMU (bundled in `quick-sandbox`, or system QEMU) is only needed to boot the resulting sandbox

## License

MIT
