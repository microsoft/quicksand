# Quicksand QEMU

This package bundles QEMU binaries for the [quicksand](https://github.com/microsoft/quicksand) VM harness.

## Installation

Included by default on supported platforms (macOS ARM64, Linux x86_64/ARM64, Windows x86_64/ARM64) when you install `quick-sandbox`:

```bash
pip install quick-sandbox
```

Or standalone:

```bash
pip install quicksand-qemu
```

## What's Included

Platform-specific QEMU binaries:
- `qemu-system-x86_64` or `qemu-system-aarch64` (depending on architecture)
- `qemu-img` for disk image manipulation
- Required BIOS/firmware files
- Bundled shared libraries (no system dependencies)

## Using System QEMU Instead

If you prefer to use your system's QEMU installation, install `quicksand-core` and `quicksand-kernel` instead of `quick-sandbox`:

```bash
pip install quicksand-core quicksand-kernel
```

Quicksand will automatically detect QEMU in your PATH. Networked sandboxes (including the default `NetworkPolicy.MOUNTS_ONLY`) require **system QEMU 7.2 or newer** (`-netdev stream`); older system QEMU builds only support `network=NetworkPolicy.NONE`. On supported x86_64 and ARM64 platforms (`darwin/arm64` and `darwin/x86_64` on macOS 13.0+, `linux/x86_64`, `linux/aarch64`, `win32/AMD64`, `win32/ARM64`), `quicksand-core` automatically installs the prebuilt `quicksand-net` wheel (including a `macosx_13_0_universal2` wheel covering Apple Silicon, Intel macOS, and Rosetta on macOS 13.0+); if a matching prebuilt wheel is unavailable on a supported x86_64/ARM64 OS, build `quicksand-net` from a source checkout with Go 1.27.3 (or Go 1.21+ with `GOTOOLCHAIN=auto`). Unsupported CPU architectures are not runnable targets because `quicksand-kernel` and `quicksand-net` only support x86_64 and ARM64 (the `quicksand-net` dependency marker only avoids failing `quicksand-core` installation).

## Package Size

Wheel download sizes vary by platform (~15 MB on macOS ARM64, ~16 MB on Linux x86_64/ARM64, ~35–44 MB on Windows ARM64/x86_64) because each wheel bundles QEMU, firmware, and shared libraries so quicksand works out of the box without system configuration.

## License

MIT (quicksand-qemu wrapper)

QEMU binaries are licensed under GPL v2. See the bundled `licenses/` directory for full license texts.
