# Quicksand Kernel

A pre-built Linux kernel and initramfs that boot any container filesystem as a quicksand guest.

The initramfs carries quicksand's own init (`quicksand-init`), the guest agent, and the kernel modules quicksand needs. Because the kernel, init, and agent all live outside the root disk, the root filesystem can be an unmodified export of any Docker image. No init system, shell, package manager, or agent service needs to exist inside it, so distroless and scratch images work.

```bash
pip install quicksand-kernel
```

```python
from quicksand_kernel import get_kernel

k = get_kernel()          # host architecture
print(k.kernel)           # .../quicksand-arm64.kernel
print(k.initrd)           # .../quicksand-arm64.initrd
print(k.version)          # Linux release string
```

The wheel contains one architecture. `get_kernel("amd64")` or `get_kernel("arm64")` raises `FileNotFoundError` if that architecture's files are not installed.

## What is inside

| File | Contents |
|------|----------|
| `quicksand-<arch>.kernel` | Alpine's `linux-virt` kernel (`vmlinuz`). About 10 MB. |
| `quicksand-<arch>.initrd` | gzip newc cpio with `/init`, the guest agent, `/sbin/mke2fs`, and modules. About 5 MB. |
| `quicksand-<arch>.version` | The Linux release string. |
| `licenses/COPYING`, `licenses/COPYING.LGPL`, `licenses/SOURCES.md` | GPL-2.0/LGPL-2.1 license texts and upstream kernel / Alpine aports source URLs. |

- **Boot-critical modules** (`virtio_mmio`, `virtio_pci`, `virtio_console`, `virtio_blk`, `virtio_net`, `ext4`) are listed in `/modules/boot.load` and loaded by `/init` unless built into the kernel.
- **On-demand modules** (`9pnet_virtio`, `9p`, `cifs`, `virtio_gpu`, `virtio_input`, `evdev`, `uinput`, `ehci_pci`, `usbhid`, `hid_generic`, `crypto/*`, `nls/*`) ship with filtered `modules.dep` and `modules.alias` tables and load on demand via `/run/quicksand/modprobe` (a multi-call entry point of `quicksand-init`).
- **Fast loading & size**: Modules are stored decompressed so `finit_module` loads them without in-kernel decompression. Each complete platform wheel is ~15 MB and publishes directly to PyPI.

## Boot sequence

QEMU is given the kernel and initramfs exactly as it is for packaged images. `/init` then:

1. Mounts `/proc`, `/sys`, and devtmpfs on `/dev`.
2. Loads the boot-critical modules listed in `/modules/boot.load` in dependency order.
3. Creates `/dev/virtio-ports/<name>` symlinks from sysfs, which udev would normally do. The agent's virtio-serial transport depends on this.
4. Brings up `lo` unconditionally. Unless `quicksand.net=none` is set on the kernel command line (`network=False`), configures `eth0` with the `quicksand-net` virtual-network address (`10.0.2.15/24` via `10.0.2.2`) using the classic ioctl interface.
5. Mounts `/dev/vda` on `/newroot` as ext4.
6. Mounts a tmpfs at `/newroot/run/quicksand`, copies the agent, `/init` (as `modprobe`), and the module tree there, and writes `/etc/resolv.conf` (unless `quicksand.net=none`) and a minimal `/etc/hosts` when `/etc` exists.
7. Frees the initramfs files, moves `/dev`, `/proc`, and `/sys` into `/newroot`, and switches root.
8. Mounts `/dev/pts` (`devpts`) and `/dev/shm` (`tmpfs`), sets `/proc/sys/kernel/modprobe` to `/run/quicksand/modprobe`, sets the hostname from `/etc/hostname` (defaulting to `quicksand`), and installs `SIGTERM`/`SIGINT`/`SIGUSR2` handlers for clean power-off.
9. Runs the agent from `/run/quicksand`, stays PID 1, reaps zombies, and restarts the agent if it exits.

The init is `src/bin/quicksand-init.rs` in the guest-agent crate, statically linked against musl with no dependency beyond `libc`.

## Building

The wheel build hook (`hatch_build.py`) runs the build in Docker when artifacts or licenses are missing, inputs have changed (tracked via `.buildhash`), or `QUICKSAND_REBUILD_IMAGES=1` is set:

```bash
uv build --package quicksand-kernel
```

The three-stage Dockerfile under `quicksand_kernel/docker/` builds one host-matched platform wheel per invocation:

- **Stage 1 (`rust:alpine`)**: compiles `quicksand-init` and the guest agent.
- **Stage 2 (Alpine)**: installs `linux-virt` and `spdx-licenses-text`, then runs `assemble_initramfs.py`.
- **Stage 3**: exports the artifacts and bundled GPL-2.0/LGPL-2.1 license files (`licenses/COPYING`, `licenses/COPYING.LGPL`, `licenses/SOURCES.md`).

## Status

`quicksand-kernel` is the shared boot path for shipped images, local builds (`quicksand dev build-image <source> --name <name>`), and Dockerless OCI images (`Sandbox(image="alpine:3.23")`):

- **Dockerless OCI conversion**: `quicksand-core` pulls OCI layers over HTTPS, merges whiteouts in Python, and boots this initramfs once with `quicksand.mkfs=1` to format and populate an ext4 `image.qcow2` via `/sbin/mke2fs` without Docker on the host.
- **Zero guest tooling required**: The initramfs guest agent mounts shares, resizes the root filesystem, syncs disks through syscalls, and runs argv commands without a shell.

## License

MIT for the package and init. The bundled kernel is GPL-2.0.
