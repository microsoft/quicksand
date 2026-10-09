# Quicksand Kernel

A pre-built Linux kernel and initramfs that boot any container filesystem as a quicksand guest.

The initramfs carries quicksand's own init (`quicksand-init`), the guest agent, and the kernel modules quicksand needs. Because the kernel, init, and agent all live outside the root disk, the root filesystem can be an unmodified export of any Docker image. No init system, shell, package manager, or agent service needs to exist inside it, so distroless and scratch images work.

```bash
pip install quicksand-kernel
# or
quicksand install kernel
```

```python
from quicksand_kernel import get_kernel

k = get_kernel()          # host architecture
print(k.kernel)           # .../quicksand-arm64.kernel
print(k.initrd)           # .../quicksand-arm64.initrd
print(k.version)          # 6.18.55-0-virt
```

## What is inside

| File | Contents |
|------|----------|
| `quicksand-<arch>.kernel` | Alpine's `linux-virt` kernel (`vmlinuz`). About 10 MB. |
| `quicksand-<arch>.initrd` | gzip newc cpio with `/init`, the guest agent, and modules. About 3 MB. |
| `quicksand-<arch>.version` | The Linux release string. |

Modules shipped: virtio-mmio, virtio-pci, virtio-blk, virtio-net, ext4, 9p with the virtio transport, cifs, and the crypto and NLS modules cifs requests. They are stored decompressed so the init can load them with `finit_module` without in-kernel decompression.

## Boot sequence

QEMU is given the kernel and initramfs exactly as it is for packaged images. `/init` then:

1. Mounts `/proc`, `/sys`, and devtmpfs on `/dev`.
2. Loads the modules listed in `/modules/modules.load`, in dependency order.
3. Creates `/dev/virtio-ports/<name>` symlinks from sysfs, which udev would normally do. The agent's virtio-serial transport depends on this.
4. Configures `eth0` with the QEMU user-mode address (10.0.2.15/24 via 10.0.2.2) using the classic ioctl interface, and brings up `lo`.
5. Mounts `/dev/vda` on `/newroot` as ext4.
6. Mounts a tmpfs at `/newroot/run/quicksand` and copies the agent and module tree there. Writes `/etc/resolv.conf` (nameserver 10.0.2.3) and a minimal `/etc/hosts` into the root overlay when `/etc` exists.
7. Moves `/dev`, `/proc`, and `/sys` into the new root and switches root.
8. Runs the agent from `/run/quicksand`, stays PID 1, reaps zombies, and restarts the agent if it exits.

The init is `src/bin/quicksand-init.rs` in the guest-agent crate, about 300 lines of Rust with no dependency beyond libc, statically linked against musl.

## Measurements

From the design spike on Apple Silicon with HVF, five runs each, boot plus one command:

| Image | Median boot |
|-------|-------------|
| Provisioned Alpine base (OpenRC) | 0.37 s |
| Provisioned Debian base (systemd) | 0.98 s |
| Pristine `alpine:3.21` with this kernel | 0.41 s |
| Pristine `gcr.io/distroless/python3-debian12` with this kernel | 0.40 s |

Of the init's own 215 ms, about 208 ms is eagerly loading the 147 crypto and NLS modules that cifs may request. Loading those on demand through a modprobe helper would bring the init under 30 ms. That optimization is deliberately deferred.

CIFS mounts through the unmodified host mount path work on a pristine image with the shipped modules.

The x86_64 build was verified by booting a pristine amd64 `alpine:3.21` under TCG emulation on an Apple Silicon host. The init, networking, and modules behave the same there; the `q35` machine uses virtio-pci, which is built into that kernel, so the amd64 initramfs carries two fewer boot modules.

## Building

The wheel build hook (`hatch_build.py`) runs the build in Docker when the artifacts are missing:

```bash
uv build --package quicksand-kernel
```

The build is a three-stage Dockerfile under `quicksand_kernel/docker/`. Stage 1 compiles the init and agent on `rust:alpine`. Stage 2 installs `linux-virt` on Alpine and runs `assemble_initramfs.py`. Stage 3 exports the artifacts. One architecture is built per invocation, selected from the host, and the wheel is tagged for that platform. The kernel is Linux, GPL-2.0; the exact Alpine package is recorded in the `.version` file and its source is available from Alpine's aports.

## Status

This package is the boot path for pristine images: `quicksand dev build-image <source> --name <name> --pristine` stores a container filesystem unmodified with a manifest that names this package, and the resolver supplies the kernel and initramfs from here at launch. The guest agent in the initramfs mounts shares, grows the root filesystem, and syncs through syscalls, and runs argv commands without a shell, so a pristine image needs no tooling at all. The host gates each of these on capabilities the agent advertises, so packaged images with older agents keep using shell commands.

## License

MIT for the package and init. The bundled kernel is GPL-2.0.
