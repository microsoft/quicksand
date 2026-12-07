# Sandbox Lifecycle: Under the Hood

Companion to [Sandbox Lifecycle](../user-guide/02-sandbox-lifecycle.md).

## Sandbox kwargs to QEMU command

```python
from quicksand import UbuntuSandbox

UbuntuSandbox(
    memory="2G",
    cpus=4,
    accel="auto",
)
```

```bash
qemu-system-aarch64 \
  -nodefaults \
  -machine virt \
  -m 2G \
  -smp 4 \
  -L /path/to/share/qemu \
  -accel hvf \
  -cpu host \
  ...
```

| Config field | QEMU flag | Notes |
|---|---|---|
| `memory="2G"` | `-m 2G` | Passed through as-is |
| `cpus=4` | `-smp 4` | Number of virtual CPU cores |
| `accel="auto"` | `-accel hvf` (macOS) | Auto-detected per platform (see below) |
| `image=...` (or `UbuntuSandbox`) | `-kernel`, `-initrd`, `-drive` | Resolved to image files on disk |

`-nodefaults` strips QEMU's built-in devices (floppy, CD-ROM, serial ports, etc.) so the command builds the VM from scratch with only what's needed.

## Machine type

The `-machine` flag is selected automatically based on architecture and platform:

| Architecture | Platform | Machine | Why |
|---|---|---|---|
| ARM64 | Any | `virt` | ARM's standard virtual machine type |
| x86_64 | Any | `q35` | Full-featured Intel chipset |

## Hardware acceleration

```python
UbuntuSandbox()  # accel defaults to "auto"
```

Auto-detection selects the best available accelerator:

| Platform | Accelerator | QEMU flags | CPU performance |
|---|---|---|---|
| macOS | HVF | `-accel hvf -cpu host` | Near-native |
| Linux | KVM | `-accel kvm -cpu host` | Near-native |
| Windows | WHPX | `-accel whpx -cpu host` | Near-native |
| Any (fallback) | TCG | `-accel tcg -cpu max` | 10-50x slower |

With hardware acceleration (`-cpu host`), the guest runs on the real CPU. With TCG (`-cpu max`), QEMU translates every instruction in software.

On Windows x86_64 only, WHPX gets an extra flag: `-accel whpx,kernel-irqchip=off`. Routing interrupts through userspace keeps device interrupts reliable alongside the guest's `noapic` boot parameter.

## Device naming by machine type

The machine type determines how virtio devices are attached:

| Machine | Block device | Network device | Bus type |
|---|---|---|---|
| `virt` (ARM64) | `virtio-blk-device` | `virtio-net-device` | MMIO |
| `q35` (x86_64) | `virtio-blk-pci` | `virtio-net-pci` | PCI |

PCI devices have a small overhead from bus emulation. MMIO devices (used by `virt`) skip this entirely.

## Full assembled command

Putting it all together, here's what Quicksand generates for a typical macOS ARM64 headless sandbox:

```bash
qemu-system-aarch64 \
  -nodefaults \
  -machine virt \
  -m 512M \
  -smp 1 \
  -L /path/to/share/qemu \
  -object iothread,id=iothread0 \
  -drive file=overlay.qcow2,format=qcow2,if=none,id=drive0,cache=writethrough,discard=unmap,detect-zeroes=unmap \
  -device virtio-blk-device,drive=drive0,iothread=iothread0 \
  -serial stdio \
  -nographic -vga none \
  -cpu host \
  -accel hvf \
  -qmp tcp:127.0.0.1:4444,server,nowait \
  -kernel /path/to/quicksand-arm64.kernel \
  -append "root=/dev/vda rw rootflags=rw console=ttyAMA0 rootfstype=ext4 quiet loglevel=0 raid=noautodetect quicksand_token=abc123 quicksand_port=8080" \
  -initrd /path/to/quicksand-arm64.initrd \
  -netdev stream,id=net0,addr.type=unix,addr.path=/tmp/quicksand-net.sock \
  -device virtio-net-device,netdev=net0
```

Every flag here maps back to either a `Sandbox` kwarg or an automatic platform decision (on Windows, `-netdev stream` uses `addr.type=inet,addr.host=127.0.0.1,addr.port=...` instead of a Unix socket).
