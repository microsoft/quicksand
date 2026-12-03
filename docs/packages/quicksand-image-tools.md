# Quicksand Image Tools

This package provides development tools for building custom VM images from Dockerfiles, exporting portable `.qsi` archives, and scaffolding publishable image packages for the [quicksand](https://github.com/microsoft/quicksand) agent harness.

> **Just want to boot an existing registry image?** You don't need this package or Docker. Install `quick-sandbox` and pass `Sandbox(image="docker://python:3.12-slim")` directly to pull and boot OCI images without Docker. Use `quicksand-image-tools` when building from a custom `Dockerfile`, exporting `.qsi` archives, or authoring an image package.

## Installation

```bash
pip install 'quick-sandbox[dev]'
```

Or add the `dev` extra via the CLI:

```bash
quicksand install dev
```

Image-building commands require Docker (ext4/qcow2 conversion runs inside Docker); `quicksand dev scaffold` requires neither Docker nor QEMU. QEMU (`quicksand install qemu`) is only required to boot images.

## Build from a Docker image or Dockerfile

The simplest way to get a custom image is to start from any Docker image or Dockerfile. The tool pulls the image (or builds your Dockerfile), exports its root filesystem unmodified to a qcow2 disk, and stores it under `~/.quicksand/images/<name>/` to boot with the shared `quicksand-kernel` package.

```bash
# From a Docker tag
quicksand dev build-image python:3.12 --name py312

# From a Dockerfile whose FROM can be anything
quicksand dev build-image ./Dockerfile --name my-tool
```

`quicksand-image-tools build-image SOURCE --name NAME` is the same command on this package's own CLI.

Launch the result by name. Everything downstream (saves, checkpoints, mounts, port forwards) works unchanged.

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
| `--platform linux/amd64` | Export the rootfs for a specific architecture (defaults to the host). Exporting a foreign architecture succeeds even when only the host `quicksand-kernel` wheel is installed, but booting that image under TCG requires the matching target-architecture `quicksand-kernel` artifacts (or copying the resolved image directory's contents — e.g. `cp -rL`, since on POSIX the named entry is a symlink into `.generations/` — to a matching host). |
| `--rebuild` | Pull and rebuild even if the stored image already matches the source's image ID. Use this when a tag has moved. Rebuilding replaces the backing disk, so saves created from an earlier build of that image are rejected on restore rather than attached to the new disk. |
| `--workspace DIR` | Store under `DIR/.quicksand/images/` instead of `~/.quicksand/images/`. Images in `$CWD/.quicksand/images/` are found before global ones. |

Any container image works, including Alpine, Ubuntu, Debian, distroless, and scratch.

For every local image the manifest records the Docker image's `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD`, available on a running sandbox as `sb.image_config` (including `sb.image_config.default_command`). `execute()` applies `ENV` and uses `WORKDIR` as the default working directory. `USER` is recorded rather than applied automatically; pass `user=` explicitly (accepting usernames, numeric UIDs, or `user:group` / `uid:gid` pairs, e.g. `user=sb.image_config.user`) to drop privileges.

Pristine images run commands as root and do not require `sudo`, `mount`, or `resize2fs`. The guest agent in `quicksand-kernel` mounts shares, grows the root filesystem, and flushes disks through syscalls, so host mounts, `disk_size`, and `save()` all work. Images without `/bin/sh` run commands through the list form, `execute(["/usr/bin/python3", "-c", "..."])`, which runs the program directly.

Each stored image is a directory:

```
~/.quicksand/images/py312/
├── manifest.json     # name, source, Docker image ID, architecture, config, kernel provider
└── image.qcow2       # root filesystem
```

## Portable single-file `.qsi` images

You can package any local image into a single `.qsi` archive to share with teammates, store in CI artifacts, or boot directly without registering it in a store:

```bash
# Build straight to a portable .qsi file
quicksand dev build-image python:3.12 -o python312.qsi

# Or export an existing local image
quicksand dev export-image py312 -o python312.qsi
```

Launch a `.qsi` file directly from Python or the CLI:

```python
from quicksand import Sandbox, inspect_qsi, pack_qsi

manifest = inspect_qsi("python312.qsi")

async with Sandbox(image="python312.qsi") as sb:
    result = await sb.execute("python --version")
```

```bash
quicksand run ./python312.qsi
```

A `.qsi` file is an uncompressed (`ZIP_STORED`) ZIP archive containing `manifest.json`, `image.qcow2`, and optional `image.kernel` / `image.initrd`. On first boot it is verified and unpacked once into `~/.quicksand/cache/qsi/<sha256>/`, so repeat boots are instant and `save()` / restore work across macOS, Linux, and Windows (stop any sandboxes using it and remove `~/.quicksand/cache/qsi` to reclaim cache space).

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

`build_image(dockerfile, output_path=None, *, manifest_path=None)` is the lower-level call that builds any standard Dockerfile to a raw pristine qcow2 (and writes an OCI `manifest.json` when `manifest_path` is provided).

## CLI Reference

### `quicksand-image-tools build-image <source> --name <name> [--platform P] [--rebuild] [--workspace DIR]`

Convert a Docker image reference or a Dockerfile into a local pristine quicksand image. Also available as `quicksand dev build-image`.

### `quicksand-image-tools build-image <source> -o <file.qsi> [--name <name>] [--force] [--platform P] [--rebuild] [--workspace DIR]`

Build a Docker image reference or Dockerfile directly into a portable single-file `.qsi` archive. Also available as `quicksand dev build-image <source> -o <file.qsi>`.

### `quicksand-image-tools export-image <name-or-dir> -o <file.qsi> [--force]`

Export an existing local image (by name or directory path) into a portable single-file `.qsi` archive. Also available as `quicksand dev export-image`.

### `quicksand-image-tools build-image <dockerfile> [-o output.qcow2] [--cache-dir dir] [--platform P]`

Raw mode. Build a Dockerfile to a pristine qcow2 file.

### `quicksand-image-tools package init <name> [--from IMAGE] [-o DIR]`

Scaffold a publishable pristine image package (`pyproject.toml`, `hatch_build.py`, `__init__.py`, `docker/Dockerfile`). Also available as `quicksand dev scaffold`.

## Python API Reference

### `build_image_from_docker(source, name, *, workspace=None, platform=None, rebuild=False, log=None)`

Build a local pristine image from a Docker reference or Dockerfile path.

- `source`: Docker image reference (`python:3.12`) or path to a Dockerfile
- `name`: Name to store the image under
- `workspace`: Parent directory for the store (default: home directory)
- `platform`: Docker platform such as `linux/amd64`
- `rebuild`: Force a pull and rebuild
- `log`: Optional logger for progress output

Returns the `Path` to the image directory.

### `build_image(dockerfile, output_path=None, cache_dir=None, force=False, log=None, *, platform=None, pull=None, no_cache=None, manifest_path=None, extra_context_files=None, forward_python_indexes=False, min_fs_size_mb=None)`

Build a pristine VM image from a standard Dockerfile.

- `dockerfile`: Path to a Dockerfile
- `output_path`: Where to save the qcow2 image (default: cached by hash)
- `cache_dir`: Cache directory (default: `~/.cache/quicksand/images/`)
- `force`: Rebuild and bypass Docker's layer cache
- `log`: Optional logger for progress output
- `platform`: Docker platform such as `linux/amd64`
- `pull`: Whether to pass `--pull` to `docker build` (defaults to `force`)
- `no_cache`: Whether to pass `--no-cache` to `docker build` (defaults to `True` when `force` or `forward_python_indexes` is set, or when the Dockerfile mounts the `python_indexes` secret)
- `manifest_path`: Optional path to write `manifest.json` with image `arch` and OCI `config`
- `extra_context_files`: Optional mapping of relative paths to bytes injected into the staged build context
- `forward_python_indexes`: Forward host `PIP_*`/`UV_*` index env vars via a BuildKit secret (`id=python_indexes`)
- `min_fs_size_mb`: Optional minimum ext4 rootfs size in MB

Returns the `Path` to the built qcow2 image.

### `get_agent_source_dir()`

Returns the `Path` to the Rust guest-agent and `quicksand-init` crate (`quicksand-guest-agent/`), used by `quicksand-kernel` during initramfs builds.

## How It Works

`quicksand-image-tools` pulls the Docker image (or builds your Dockerfile), exports its container filesystem untouched, and converts it to a qcow2 disk. Named exports (`quicksand dev build-image --name ...` / `build_image_from_docker()`) write a local-store `manifest.json` recording the image's Docker config (`ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, `CMD`) and `kernel: "quicksand-kernel"`; raw `build_image()` calls write no manifest unless `manifest_path=` is passed (which records `arch` and OCI `config`). At boot, `quicksand-kernel` supplies the Linux kernel, `quicksand-init`, guest agent, and on-demand modules outside the root disk.

## Requirements

- Docker must be installed and running to build images (ext4/qcow2 conversion runs inside Docker — no host QEMU required to build or scaffold)
- Host QEMU (bundled via `quicksand install qemu`, or system QEMU) is only needed to boot the resulting sandbox

## License

MIT
