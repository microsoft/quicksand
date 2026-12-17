# Installation: Under the Hood

Companion to [Installation](../user-guide/01-installation.md).

## Bundled QEMU (`quicksand-qemu`)

Installs a pre-built QEMU binary and its runtime dependencies into a Python package (`quicksand-qemu`, included by default with `quick-sandbox`). The package provides:

```
quicksand_qemu/bin/
├── qemu-system-aarch64      # or qemu-system-x86_64
├── qemu-img                 # Disk image manipulation tool
├── lib/                     # Shared libraries (libglib, libcrypto, etc.)
└── share/qemu/              # Firmware files (BIOS, EFI, keymaps)
```

At runtime, Quicksand locates this via `quicksand_qemu.get_bin_dir()` and passes the firmware directory to QEMU:

```bash
qemu-system-aarch64 ... -L /path/to/share/qemu
```

The `-L` flag tells QEMU where to find firmware and keymap files. Without it, QEMU falls back to compile-time defaults which may not exist.

If the bundled package isn't installed, Quicksand falls back to system QEMU on `PATH`:

- **Automatic skip via PEP 508 markers**: `quick-sandbox` omits `quicksand-qemu` on platforms without a bundled wheel (such as Intel macOS), falling back to system QEMU.
- **Minimum version (QEMU 7.2+)**: Networked sandboxes (including the default `NetworkPolicy.deny_all()`) attach `quicksand-net` via QEMU's `-netdev stream` backend, which requires **QEMU 7.2 or newer** (verified before launch by `check_qemu_stream_netdev()`). `network=False` bypasses this requirement.

## Shared kernel (`quicksand-kernel`)

`quicksand-kernel` (~15 MB platform wheel, installed automatically with `quick-sandbox` or via `pip install quicksand-kernel`) bundles Alpine's `linux-virt` kernel (~10 MB) and an initramfs (~5 MB) containing:

- `quicksand-init` (PID 1 init and on-demand `modprobe` multi-call binary)
- The static musl guest agent (`quicksand-guest-agent`)
- `/sbin/mke2fs` (used by the one-shot `quicksand.mkfs=1` VM for Dockerless OCI ext4 builds)
- Virtio, `ext4`, `9p`, `cifs`, and desktop display/input kernel modules

Every image — OCI container images, local builds, and shipped rootfs packages — boots with `quicksand-kernel`.

### Windows ARM64 and interpreter architecture

quicksand-qemu 0.6.0 packages are single-architecture wheels: `win_amd64` contains x86_64
executables and `win_arm64` contains ARM64 executables, directly in `bin/`.
Windows ARM64 can run x86_64 Python through emulation, which affects wheel selection:

| | Python arch | pip accepts | QEMU needed |
|---|---|---|---|
| Real x86_64 Windows | x86_64 | `win_amd64` | x86_64 |
| ARM64 Windows, native Python | ARM64 | `win_arm64` | ARM64 |
| **ARM64 Windows, emulated Python** | **x86_64** | **`win_amd64`** | **ARM64** |

The third row is the problem. pip's wheel compatibility tags (PEP 425) match the Python interpreter's platform, not the hardware. An emulated x86_64 Python will only install `win_amd64` wheels — but the machine needs ARM64 QEMU binaries for hardware acceleration (WHPX).

Use native ARM64 Python on Windows ARM64 so pip selects the ARM64 QEMU and image
wheels. Installing a single-architecture x64 QEMU wheel under emulated Python can
produce an architecture-mismatch error at runtime.

The current pipeline publishes both Windows wheels without merging them.
`_find_bundled_runtime()` still supports legacy combined wheels with
`bin/x86_64/` and `bin/arm64/` subdirectories, selecting by native hardware
architecture. That is backward compatibility, not the layout of the current release.

### Platform wheel matrix

#### quicksand-qemu 0.6.0: build runners → wheels

quicksand-qemu is in `_SKIP` — never retagged. Each runner produces exactly one wheel.

| Runner | QEMU Binary | Wheel Tag |
|--------|-------------|-----------|
| `ubuntu-24.04` | qemu-system-x86_64 (Linux) | `manylinux_<major>_<minor>_x86_64` |
| `ubuntu-24.04-arm` | qemu-system-aarch64 (Linux) | `manylinux_<major>_<minor>_aarch64` |
| `macos-15` | qemu-system-aarch64 (macOS) | `macosx_10_13_universal2` |
| `windows-2025` | qemu-system-x86_64.exe | `win_amd64` |
| `windows-11-arm` | qemu-system-aarch64.exe | `win_arm64` ¹ |

Linux manylinux versions are derived from versioned symbols in the bundled ELF
binaries and libraries. They are not fixed at glibc 2.17; pip selects a wheel
compatible with the host's glibc version.
The published quicksand-qemu 0.6.0 Linux wheels require glibc 2.38 or newer.
On older systems, use a compatible system QEMU instead.

With quicksand-build-tools 0.6.0, custom Linux build hooks must pass the bundled
binary directory as `bin_dir` to `BinaryBundler.set_platform_wheel_tag()` and
include auditwheel in their build dependencies. The QEMU hook supplies both;
applications using `Sandbox` do not need to change their build configuration.

¹ **Windows ARM64 tag override:**
- Under emulated x86_64 Python on an ARM64 runner, `sysconfig.get_platform()` returns `win-amd64`, which would produce a colliding `win_amd64` wheel holding ARM64 binaries.
- `BinaryBundler.set_platform_wheel_tag()` (`quicksand-build-tools`) and `set_platform_wheel_tag()` (`quicksand-image-tools`) read the native architecture from `HKLM\...\PROCESSOR_ARCHITECTURE` and emit `win_arm64`. Native ARM64 Python already reports `win_arm64`.

#### Image wheels (ubuntu, alpine, etc.): build runners → retag

Image wheels contain architecture-specific VM data that is portable across host
operating systems. Retag runs only on `RETAG_RUNNERS`; these are the two image builders.

| Runner | Builds | Retag produces |
|--------|--------|----------------|
| `ubuntu-24.04` | `manylinux_2_17_x86_64` | + `macosx_10_13_x86_64`, `win_amd64` |
| `ubuntu-24.04-arm` | `manylinux_2_17_aarch64` | + `macosx_11_0_arm64`, `win_arm64` |

#### quicksand-qemu: host → pip install

| Host OS | Hardware | Python Arch | pip picks | QEMU binary used | HW accel |
|---------|----------|-------------|-----------|------------------|----------|
| Linux | x86_64 | x86_64 | compatible `manylinux_*_x86_64` | qemu-system-x86_64 | KVM ✅ |
| Linux | arm64 | arm64 | compatible `manylinux_*_aarch64` | qemu-system-aarch64 | KVM ✅ |
| macOS Intel | x86_64 | x86_64 | — (skipped by marker) | system QEMU (Homebrew) | HVF ✅ |
| macOS Apple Silicon | arm64 | arm64 | `macosx_10_13_universal2` | qemu-system-aarch64 | HVF ✅ |
| macOS Rosetta | arm64 | x86_64 | — (skipped by marker) | system QEMU (Homebrew) | TCG ❌ |
| Windows | x86_64 | x86_64 | `win_amd64` | qemu-system-x86_64 | WHPX ✅ |
| Windows | arm64 | x86_64 (emulated) | `win_amd64` | architecture mismatch; use native Python | — |
| Windows | arm64 | arm64 (native) | `win_arm64` | qemu-system-aarch64 | WHPX ✅ |

**Notes:**

- **macOS QEMU is ARM64 only.** Despite the `universal2` tag, the 0.6.0 wheel contains only an ARM64 QEMU executable. `quick-sandbox` skips it on Intel macOS; use system QEMU 7.2+ (for example via Homebrew).
- **`quicksand-net` wheels** — published for Linux (`x86_64`, `aarch64` — `manylinux_2_17` + `musllinux_1_1`), macOS (`macosx_13_0_universal2` covering Apple Silicon, Intel, and Rosetta on macOS 13.0+, matching Go 1.27), and Windows (`AMD64`, `ARM64`). Unsupported CPU architectures skip `quicksand-net` via PEP 508 markers; source builds require Go 1.27.3 (or Go 1.21+ with `GOTOOLCHAIN=auto`).
- **Rosetta Python** — rare; gets no bundled QEMU wheel and falls back to system QEMU with software emulation (TCG).
- **Acceleration** — requires support in both the host and QEMU build; the table lists the preferred accelerator, not a guarantee on every host.
- **Single-architecture wheels** — all current QEMU wheels contain one architecture.

## Pre-built image packages (PyPI wheels vs GHCR OCI images)

All shipped Python packages stay under PyPI's 100 MB limit and publish directly to PyPI:

- `quicksand-alpine` (~8 MB), `quicksand-ubuntu` (~48 MB), `quicksand-kernel` (~15 MB), and `quicksand-qemu` publish platform wheels with their binaries/disks bundled inside.
- `quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, and `quicksand-cua` publish tiny pure-Python (`py3-none-any`) wrapper wheels whose `DEFAULT_IMAGE` pins their matching per-package multi-arch OCI image tag at `ghcr.io/microsoft/quicksand/<name>:<version>`.

Shipped image packages (`quicksand-ubuntu` and `quicksand-alpine`) are standalone pristine rootfs packages that depend on `quicksand-kernel` for the shared Linux kernel and initramfs:

```
quicksand_ubuntu/images/arm64/
├── image.qcow2                  # Root filesystem (qcow2 format)
└── manifest.json                # OCI metadata (ENV, WORKDIR, etc.)
```

`quicksand-kernel` supplies the `-kernel` and `-initrd` arguments, while each sandbox runs on a copy-on-write qcow2 overlay backed by the image's `.qcow2`:

```bash
qemu-system-aarch64 \
  -kernel  /path/to/quicksand-arm64.kernel \
  -initrd  /path/to/quicksand-arm64.initrd \
  -drive   file=overlay.qcow2,format=qcow2,...
```

The `-drive` never points directly at the base qcow2. Quicksand creates a copy-on-write overlay on top of it (see [Save and Rollback](05-save-and-rollback.md)), so the base image is never modified.

OCI images are cached under `$QUICKSAND_HOME/cache/oci/` and `pypi://` wheels under `$QUICKSAND_HOME/cache/pypi/`. `QUICKSAND_HOME` defaults to `~/.quicksand` (see [Docker & OCI Images: Under the Hood](docker-images.md)).
