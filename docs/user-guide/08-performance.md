# Performance

*See [Under the Hood: Performance](../under-the-hood/08-performance.md) for the specific QEMU flags behind each optimization.*

## Boot time

Measured with `quicksand benchmark <image> -n 5` on macOS ARM64 (Apple M3 Max, HVF):

| Image | Boot p50 | Boot p95 |
|-------|----------|----------|
| `pypi://quicksand-alpine` | 0.37s | 0.45s |
| `pypi://quicksand-ubuntu` | 0.88s | 0.91s |
| `ghcr.io/microsoft/quicksand/alpine-desktop` (warm) | 0.47s | 0.54s |
| `ghcr.io/microsoft/quicksand/ubuntu-desktop` (warm) | 0.90s | 0.96s |
| `ghcr.io/microsoft/quicksand/agent` (warm) | 0.91s | 0.92s |
| `ghcr.io/microsoft/quicksand/cua` (warm) | 0.85s | 1.01s |

With the default [pull policy](docker-images.md#pull-policies), the first launch of an OCI image downloads and prepares it in `$QUICKSAND_HOME/cache/oci/` (default `~/.quicksand/cache/oci/`). Subsequent launches boot from cache without checking the registry:

- `python:3.12-slim`: **~1.8s cold** (first pull + boot), **~0.6s warm** (cached).

Boot time is measured from `start()` to sandbox ready (agent connected, mounts configured). The biggest factor is hardware acceleration (TCG is 10-50x slower).

## CPU performance

With hardware acceleration (KVM, HVF, WHPX), the guest runs at near-native speed. Code compiles, tests run, and browsers load at essentially the same speed as the host.

Without hardware acceleration (TCG), everything is 10-50x slower. TCG is a fallback for environments that don't support virtualization, such as CI containers and nested VMs without passthrough. If your workload is CPU-intensive, hardware acceleration is essential.

Quicksand auto-detects the best accelerator for the current platform. You can check what's in use:

```python
from quicksand import UbuntuSandbox

async with UbuntuSandbox() as sb:
    print(sb.accelerator)  # Accelerator.KVM, HVF, WHPX, or TCG
```

## Disk and startup overhead

Creating a new sandbox does not copy the base disk image — each sandbox starts with a lightweight writable layer that only stores files you add or modify. Starting multiple concurrent sandboxes from the same image is fast and shares the underlying base disk.

See [Performance: Under the Hood](../under-the-hood/08-performance.md#disk-i-o) for the underlying storage and I/O optimizations.

## Snapshot performance

| Operation | Typical time |
|-----------|-------------|
| `checkpoint()` | ~1-2 seconds (saves RAM + disk state) |
| `revert()` | ~1-2 seconds (restores RAM + disk state) |
| `save()` | ~1-5 seconds (writes disk changes to the save directory) |
| `save(compress=True)` | ~10-30 seconds (compresses saved disk data) |

`save()` writes changes in the background while the VM keeps running without pausing.

## Memory

Each sandbox uses as much host RAM as configured:

```python
UbuntuSandbox(memory="512M")  # 512MB of host RAM
UbuntuSandbox(memory="2G")    # 2GB of host RAM
```

Plus ~50-100MB of overhead for the QEMU process itself. Multiple sandboxes run concurrently but each gets its own RAM allocation.

## Platform comparison

| | Linux + KVM | macOS + HVF | Windows + WHPX | Any + TCG |
|---|---|---|---|---|
| Boot (Alpine) | < 0.5s | 0.37s | ~1-2s | ~10-30s |
| Boot (Ubuntu) | < 1s | 0.88s | ~2-3s | ~10-30s |
| CPU performance | Near-native | Near-native | Near-native | 10-50x slower |

## Tips

- **Use the smallest image that works.** Alpine (~8 MB) boots faster than Ubuntu (~48 MB).
- **Pin digests for reproducible OCI launches.** A manifest digest (`python@sha256:...`) selects the same image even after a tag moves. Use `PullPolicy.Never` to prevent registry requests.
- **Use `save()` to avoid repeated setup.** Install packages once, call `await sb.save("my-env")`, and resume with `Sandbox.load("my-env")`.
- **Avoid TCG for CPU-heavy workloads.** If you're in CI, ensure KVM is available (`/dev/kvm`).
- **Use `disk_size` sparingly.** Expanding the disk adds time to boot.
- **Concurrent sandboxes share base images.** Running 10 Ubuntu sandboxes doesn't use 10x the disk space, because each sandbox only stores its own changes.
