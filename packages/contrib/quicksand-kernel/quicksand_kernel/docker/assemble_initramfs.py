"""Assemble the quicksand initramfs. Runs inside the Alpine build stage.

Usage: python3 assemble_initramfs.py <image-arch>

Inputs are the installed ``linux-virt`` kernel under /lib/modules and /boot,
the static init at /work/init, and the static agent at
/work/quicksand-guest-agent. Outputs land in /out as
``quicksand-<arch>.kernel``, ``quicksand-<arch>.initrd`` (gzip newc cpio), and
``quicksand-<arch>.version`` (the Linux release string).

Modules are shipped decompressed so the init can load them with
``finit_module`` without relying on in-kernel decompression. ``modules.load``
lists them in dependency order. All of them are loaded eagerly at boot; lazy
loading via a modprobe helper is a possible later optimization.
"""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Modules the init loads at boot. Dependencies are resolved from modules.dep.
# Names missing on an architecture (because they are built in) are skipped.
WANTED = [
    "virtio_mmio",  # arm64 "virt" machine attaches virtio devices over MMIO
    "virtio_pci",  # x86_64 "q35" machine uses PCI (built in on some kernels)
    "virtio_blk",
    "virtio_net",
    "ext4",
    "9pnet_virtio",
    "9p",
    "cifs",
]

# Whole directories to include for the crypto and NLS modules cifs requests
# on demand. Architecture-specific accelerated variants are excluded; the
# generic implementations under kernel/crypto cover every CPU.
EXTRA_DIRS = ["kernel/crypto", "kernel/lib/crypto", "kernel/fs/nls"]


def main() -> int:
    arch = sys.argv[1]
    kver = next(Path("/lib/modules").iterdir()).name
    mod_root = Path("/lib/modules") / kver
    out = Path("/out")
    stage = Path("/stage")
    stage.mkdir()
    out.mkdir(exist_ok=True)
    print(f"kernel: {kver} ({arch})")

    deps = parse_modules_dep(mod_root / "modules.dep")
    by_name = {Path(k).name.split(".")[0]: k for k in deps}

    ordered: list[str] = []

    def visit(rel: str) -> None:
        if rel in ordered:
            return
        for d in deps[rel]:
            visit(d)
        ordered.append(rel)

    for name in WANTED:
        rel = by_name.get(name)
        if rel is None:
            print(f"note: module {name} not found, assuming built in")
            continue
        visit(rel)

    extra: list[str] = []
    for d in EXTRA_DIRS:
        for rel in deps:
            if rel.startswith(d + "/") and rel not in ordered:
                for dep in deps[rel]:
                    if dep not in ordered and dep not in extra:
                        extra.append(dep)
                extra.append(rel)

    mod_stage = stage / "modules"
    for rel in ordered + extra:
        src = mod_root / rel
        dst = mod_stage / strip_gz(rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix == ".gz":
            with gzip.open(src, "rb") as f_in, open(dst, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)
        else:
            shutil.copy(src, dst)

    (mod_stage / "modules.load").write_text(
        "# boot-critical, dependency order\n"
        + "\n".join(strip_gz(r) for r in ordered)
        + "\n# crypto/nls for cifs (loaded eagerly)\n"
        + "\n".join(strip_gz(r) for r in extra)
        + "\n"
    )
    print(f"modules: {len(ordered)} boot + {len(extra)} extra")

    shutil.copy("/work/init", stage / "init")
    os.chmod(stage / "init", 0o755)
    shutil.copy("/work/quicksand-guest-agent", stage / "quicksand-guest-agent")
    os.chmod(stage / "quicksand-guest-agent", 0o755)
    for d in ("dev", "proc", "sys", "run", "newroot"):
        (stage / d).mkdir()

    initrd = out / f"quicksand-{arch}.initrd"
    with open(initrd, "wb") as f:
        find = subprocess.Popen(["find", "."], cwd=stage, stdout=subprocess.PIPE)
        cpio = subprocess.Popen(
            ["cpio", "-o", "-H", "newc", "--owner", "0:0", "--quiet"],
            cwd=stage,
            stdin=find.stdout,
            stdout=subprocess.PIPE,
        )
        gz = subprocess.Popen(["gzip", "-9"], stdin=cpio.stdout, stdout=f)
        gz.wait()
        if find.wait() or cpio.wait() or gz.returncode:
            print("cpio failed", file=sys.stderr)
            return 1

    shutil.copy("/boot/vmlinuz-virt", out / f"quicksand-{arch}.kernel")
    (out / f"quicksand-{arch}.version").write_text(kver + "\n")
    for p in sorted(out.iterdir()):
        print(f"{p.name}: {p.stat().st_size / 1e6:.1f} MB")
    return 0


def parse_modules_dep(path: Path) -> dict[str, list[str]]:
    deps: dict[str, list[str]] = {}
    for line in path.read_text().splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        deps[key.strip()] = rest.split()
    return deps


def strip_gz(rel: str) -> str:
    return rel[:-3] if rel.endswith(".gz") else rel


if __name__ == "__main__":
    sys.exit(main())
