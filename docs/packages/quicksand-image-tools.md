# Quicksand Image Tools

This package provides development tools for building custom VM images for the [quicksand](https://github.com/microsoft/quicksand) agent harness.

## Installation

```bash
pip install quick-sandbox
quicksand install qemu dev
```

`quicksand install qemu` bundles `qemu-img` (a system `qemu-img` on `PATH` works as an alternative). Docker must be installed and running for every command below.

## Build from a Docker image or Dockerfile

The simplest way to get a custom image is to start from any Docker image. By default (when `quicksand-kernel` is installed), the tool pulls the image, exports its root filesystem unmodified to a qcow2 disk, and stores it under `~/.quicksand/images/<name>/` to boot with quicksand's external kernel and init. Pass `--provision` (or omit `quicksand-kernel`) to instead install a distro kernel, init system, networking, `quicksand` user, and guest agent inside the image.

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
| `--platform linux/amd64` | Build for a specific architecture. Defaults to the host. Cross-architecture builds compile the agent under emulation and are slow. The resulting image boots under TCG on a host of a different architecture. |
| `--rebuild` | Pull and rebuild even if the stored image already matches the source's image ID. Use this when a tag has moved. Rebuilding replaces the backing disk, so saves created from an earlier build of that image are rejected on restore rather than attached to the new disk. |
| `--workspace DIR` | Store under `DIR/.quicksand/images/` instead of `~/.quicksand/images/`. Images in `$CWD/.quicksand/images/` are found before global ones. |
| `--pristine` | Store the container filesystem unmodified and boot it with the [quicksand-kernel](quicksand-kernel.md) package. This is the default whenever `quicksand-kernel` is installed (it is part of the `dev` extra). Any image works, including distroless and scratch. The image directory holds only `image.qcow2` and `manifest.json`, and the manifest records `kernel: quicksand-kernel`. |
| `--provision` | Install a kernel, init system, networking, the `quicksand` sudo user, and the agent into the image instead. Alpine (apk) and Debian-family (apt-get) images only. Used automatically when `quicksand-kernel` is not installed. |

With `--provision`, supported source images are Alpine (apk) and Debian-family (apt-get: Debian, Ubuntu, and official images built on them such as `python`, `node`, and `golang`). Other distributions and distroless or scratch images need the default pristine mode.

For every local image the manifest records the Docker image's `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD`, available on a running sandbox as `sb.image_config` (including `sb.image_config.default_command`). `execute()` applies `ENV` and uses `WORKDIR` as the default working directory. `USER` is recorded rather than applied automatically; pass `user=` explicitly (accepting usernames, numeric UIDs, or `user:group` / `uid:gid` pairs, e.g. `user=sb.image_config.user`) to drop privileges.

Pristine images run commands as root and carry no `sudo`, `mount`, or `resize2fs`. The guest agent mounts shares, grows the root filesystem, and flushes disks through syscalls, so host mounts, `disk_size`, and `save()` all work. Images without `/bin/sh` run commands through the list form, `execute(["/usr/bin/python3", "-c", "..."])`, which runs the program directly.

Each stored image is a directory:

```
~/.quicksand/images/py312/
├── manifest.json     # name, source, Docker image ID, architecture, config, kernel provider
├── image.qcow2       # root filesystem
├── image.kernel      # (--provision only) kernel extracted from the image
└── image.initrd      # (--provision only) initrd, if the distro ships one
```

## Build from a quicksand base Dockerfile

For full control, write a Dockerfile that inherits from a quicksand base image and build it to a raw qcow2:

```bash
# Initialize a build directory (creates Dockerfile, builds base image if needed)
quicksand-image-tools init ./my-image ubuntu    # or: alpine

# Customize the generated Dockerfile, then build the VM image
quicksand-image-tools build-image ./my-image/Dockerfile -o my-image.qcow2
```

The raw qcow2 (plus `.kernel` and `.initrd` siblings) is written to `-o`. This mode does not register the image by name, so pass `--name` instead of `-o` when you want to launch it with `Sandbox(image=...)`.

### Example Dockerfile

After running `quicksand-image-tools init ./my-image ubuntu`, a Dockerfile is created with the versioned base image. Add your customizations:

```dockerfile
FROM quicksand/ubuntu-base:24.04.0

# Add your customizations here
RUN apt-get update && apt-get install -y nodejs && rm -rf /var/lib/apt/lists/*
```

The base images include the kernel, agent, and init configuration. You just add your packages.

## Python API

```python
import asyncio
from quicksand_image_tools import build_image_from_docker
from quicksand import Sandbox

async def main():
    # Provision python:3.12 and store it as "py312"
    build_image_from_docker("python:3.12", "py312")

    async with Sandbox(image="py312") as sb:
        result = await sb.execute("python --version")
        print(result.stdout)

asyncio.run(main())
```

`build_image(dockerfile, output_path=None)` is the lower-level call that builds a quicksand-compatible Dockerfile to a raw qcow2.

## Dockerfile Requirements

When building FROM a base image (`quicksand/ubuntu-base` or `quicksand/alpine-base`), or when using `--name`, you just add your packages. The base or the provisioning step handles everything else.

For scratch Dockerfiles built in raw mode, you must:

1. **Install a kernel**: Ubuntu `linux-image-virtual` or Alpine `linux-virt`
2. **Build the Rust agent** via multi-stage Docker build
3. **Configure a systemd service or OpenRC script** to run the agent on boot

See `examples/custom_image.py` for a complete working example.

## CLI Reference

### `quicksand-image-tools build-image <source> --name <name> [--platform P] [--rebuild] [--workspace DIR] [--pristine | --provision]`

Convert a Docker image reference or a Dockerfile into a local quicksand image. Also available as `quicksand dev build-image`. Stores the container filesystem unmodified (pristine) by default when `quicksand-kernel` is installed; pass `--pristine` to require it or `--provision` to install a kernel, init system, and guest agent inside the image instead.

### `quicksand-image-tools build-image <dockerfile> [-o output] [--cache-dir dir] [--platform P]`

Raw mode. Build a quicksand-compatible Dockerfile to a qcow2 file.

### `quicksand-image-tools init [directory] [ubuntu|alpine]`

Initialize a directory for building custom images.

- If no Dockerfile exists in the directory, you must specify a base image type (`ubuntu` or `alpine`)
- Automatically builds the base Docker image if it doesn't exist
- Creates a Dockerfile with the appropriate `FROM` statement

### `quicksand-image-tools build-base [ubuntu|alpine|all]`

Build base Docker images locally. Creates versioned images (e.g., `quicksand/ubuntu-base:24.04.0`) and tags them as `latest`. The version matches the installed `quicksand-ubuntu` or `quicksand-alpine` package version.

## Python API Reference

### `build_image_from_docker(source, name, *, workspace=None, platform=None, rebuild=False, pristine=None, log=None)`

Build a local image from a Docker reference or Dockerfile path.

- `source`: Docker image reference (`python:3.12`) or path to a Dockerfile
- `name`: Name to store the image under
- `workspace`: Parent directory for the store (default: home directory)
- `platform`: Docker platform such as `linux/amd64`
- `rebuild`: Force a pull and rebuild
- `pristine`: `True` to store the filesystem unmodified and boot with `quicksand-kernel`, `False` to provision inside the image, or `None` (default) to pick pristine when `quicksand-kernel` is installed
- `log`: Optional logger for progress output

Returns the `Path` to the image directory.

### `build_image(dockerfile, output_path=None, cache_dir=None, force=False, log=None, *, platform=None, pull=None)`

Build a VM image from a quicksand-compatible Dockerfile.

- `dockerfile`: Path to a Dockerfile
- `output_path`: Where to save the qcow2 image (default: cached by hash)
- `cache_dir`: Cache directory (default: `~/.cache/quicksand/images/`)
- `force`: Rebuild and bypass Docker's layer cache
- `log`: Optional logger for progress output
- `platform`: Docker platform such as `linux/amd64`
- `pull`: Whether to pass `--pull` to `docker build` (defaults to `force`)

Returns the `Path` to the built qcow2 image.

### `get_agent_source_dir()`

Returns the `Path` to the Rust agent source directory (`quicksand-guest-agent/`). This is used by image packages to set up symlinks for Docker builds.

## How It Works

1. **Pristine mode (default with `--name` when `quicksand-kernel` is installed):** pulls the Docker image (or builds your Dockerfile), exports its container filesystem untouched, converts it to a qcow2 disk, and writes a manifest recording the image's Docker config (`ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, `CMD`) and `kernel: "quicksand-kernel"`. At boot, `quicksand-kernel` supplies the Linux kernel, `quicksand-init`, guest agent, and on-demand modules outside the root disk.
2. **Provisioned mode (`--provision`, or fallback when `quicksand-kernel` is absent):** generates a wrapper Dockerfile (`FROM <your image>`) that compiles the static Rust guest agent in a `rust:alpine` stage and runs `provision/provision.sh` (Alpine/Debian-family) to install a kernel, init system, networking, sudo user, and agent service, then exports the filesystem, extracts `/boot` kernel/initrd, and converts the rootfs to qcow2.

## Requirements

- Docker must be installed and running
- QEMU tools (bundled with quicksand-core, or install separately)

## License

MIT
