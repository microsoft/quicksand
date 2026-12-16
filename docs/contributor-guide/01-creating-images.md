# Creating Images

This guide covers publishing image packages to PyPI. To run an existing registry image you don't need one: pass it straight to `Sandbox(image="python:3.12-slim")`. See [Distributing Images with Your Python Package](../user-guide/docker-images.md#distributing-images-with-your-python-package) to decide.

Quicksand ships two kinds of image packages under `packages/contrib/`:

- **Bundled PyPI wheels (<100 MB)** such as `quicksand-alpine` and `quicksand-ubuntu`: built from a standard `Dockerfile` via `quicksand-image-tools` and booted with `quicksand-kernel`. Users can `pip install` the package and import its `Sandbox` subclass, or boot it directly with `Sandbox(image="pypi://<name>")` (or `pypi://<host>/<index-path>/<name>` for private PEP 503 indexes).
- **GHCR OCI wrapper packages (>100 MB)** such as `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, and `quicksand-cua`: pure-Python wrappers whose `docker/` directories publish multi-arch OCI images to `ghcr.io/microsoft/quicksand/<name>:<version>` (see [OCI Images](../packages/oci-images.md)).

## Prerequisites

Install dev tools:
```bash
pip install 'quick-sandbox[dev]'
```

This gives you the `quicksand dev` CLI with `scaffold` and `build-image` commands.

---

## Scaffold a new image package

```bash
quicksand dev scaffold quicksand-mylinux --from ubuntu:24.04
```

This creates `quicksand-mylinux/` with a starter `Dockerfile`, `__init__.py`, and `pyproject.toml`. Use `--output-dir` to control where the package is created (defaults to `./<name>`).

## Customize the Dockerfile

Edit `quicksand-mylinux/quicksand_mylinux/docker/Dockerfile`. No kernel, init system, or guest agent is needed — `quicksand-kernel` supplies them at boot:

```dockerfile
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates sudo \
    && rm -rf /var/lib/apt/lists/*
```

If your image needs background services started on boot (such as Xorg/Xfce4 or Xvfb/Chromium), install an executable script at `/etc/quicksand/boot`. `quicksand-init` runs it in the background after `switch_root` and logs output to `/var/log/quicksand-boot.log`.

OCI `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD` from the Dockerfile are captured in `manifest.json` and exposed on `sb.image_config`. `execute()` applies `ENV` and defaults to `WORKDIR`. To select the image's user, pass `user=sb.image_config.user`; this defaults the working directory to that user's home unless you specify `cwd=`. `ENTRYPOINT` and `CMD` are metadata, not startup commands.

## Build and test

```bash
cd quicksand-mylinux
uv build
uv pip install dist/*.whl
cd ..  # run from outside the source tree so Python imports the installed wheel
```

The hatch build hook runs `quicksand_image_tools.build_image()` automatically: Docker build, export rootfs, create ext4, convert to qcow2, and write `manifest.json`. No KVM or QEMU is needed at build time.

To boot the wheel in a smoke test, make sure QEMU is installed (`quick-sandbox` bundles `quicksand-qemu`, or use a system QEMU binary):

```python
import asyncio
from quicksand_mylinux import QuicksandMylinuxSandbox

async def main():
    async with QuicksandMylinuxSandbox() as sb:  # or Sandbox(image="pypi://quicksand-mylinux")
        print((await sb.execute("cat /etc/os-release")).stdout)

asyncio.run(main())
```

## Key files

- `docker/Dockerfile` is the VM rootfs definition
- `__init__.py` exports `image` (a `PackagedImageProvider`) and `QuicksandMylinuxSandbox` (a thin `Sandbox` subclass accepting `**kwargs`)
- `pyproject.toml` declares dependencies, the `quicksand.images` entry point, and the `quicksand-image` build hook that builds `images/<arch>/image.qcow2` during `uv build`

Reference: `packages/contrib/quicksand-ubuntu/` and `packages/contrib/quicksand-alpine/` for bundled PyPI wheel examples, and `packages/contrib/quicksand-agent/` for a GHCR-backed pure-Python wrapper package.

## Release integration

All image packages build via Docker on hosted Linux x64 (`ubuntu-24.04`) and arm64 (`ubuntu-24.04-arm`) runners — no self-hosted KVM runners required.
