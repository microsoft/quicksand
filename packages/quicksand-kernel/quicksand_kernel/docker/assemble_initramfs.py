"""Assemble the quicksand initramfs. Runs inside the Alpine build stage.

Usage: python3 assemble_initramfs.py <image-arch> [alpine-version]

Inputs are the installed ``linux-virt`` kernel under /lib/modules and /boot,
the static init at /work/init, and the static agent at
/work/quicksand-guest-agent. Outputs land in /out as
``quicksand-<arch>.kernel``, ``quicksand-<arch>.initrd`` (gzip newc cpio),
``quicksand-<arch>.version`` (the Linux release string), and
``licenses/{COPYING,SOURCES.md}`` for GPL-2.0 compliance.

Boot-critical modules (virtio, ext4) are listed in ``modules/boot.load`` and
loaded eagerly by ``/init``. Filesystem, crypto, and NLS modules (9p, cifs,
crypto, nls) are shipped alongside filtered ``modules.dep`` and
``modules.alias`` tables so ``/run/quicksand/modprobe`` loads only what the
kernel requests on demand.
"""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Loaded eagerly by /init so /dev/vda, virtio-serial, and eth0 come up.
# Names missing on an architecture (because they are built in) are skipped.
BOOT_MODULES = [
    "virtio_mmio",  # arm64 "virt" machine attaches virtio devices over MMIO
    "virtio_pci",  # x86_64 "q35" machine uses PCI (built in on some kernels)
    "virtio_console",  # virtio-serial agent channel (built in on some kernels)
    "virtio_blk",
    "virtio_net",
    "ext4",
]

# Loaded on demand by /run/quicksand/modprobe when a mount or desktop boot requests them.
ONDEMAND_MODULES = [
    "9pnet_virtio",
    "9p",
    "cifs",
    # Desktop display and input devices (virtio-gpu, USB tablet, VirtIO keyboard)
    "virtio_gpu",
    "virtio_input",
    "evdev",
    "uinput",
    "ehci_pci",
    "usbhid",
    "hid_generic",
]

# Whole directories shipped for the crypto and NLS modules cifs requests
# on demand. Architecture-specific accelerated variants are excluded; the
# generic implementations under kernel/crypto cover every CPU.
EXTRA_DIRS = ["kernel/crypto", "kernel/lib/crypto", "kernel/fs/nls"]

GPL2_SOURCE_TEXT = Path("/usr/share/spdx/text/GPL-2.0-only.txt")
LGPL21_SOURCE_TEXT = Path("/usr/share/spdx/text/LGPL-2.1-or-later.txt")


def normalize_mod_name(name: str) -> str:
    return name.replace("-", "_")


def main() -> int:
    arch = sys.argv[1]
    alpine_version = sys.argv[2] if len(sys.argv) > 2 else "3.23"
    kver = next(Path("/lib/modules").iterdir()).name
    mod_root = Path("/lib/modules") / kver
    out = Path("/out")
    stage = Path("/stage")
    stage.mkdir()
    out.mkdir(exist_ok=True)
    print(f"kernel: {kver} ({arch})")

    deps = parse_modules_dep(mod_root / "modules.dep")
    by_name = {normalize_mod_name(Path(k).name.split(".")[0]): k for k in deps}
    builtin_path = mod_root / "modules.builtin"
    builtin_names: set[str] | None = None
    if builtin_path.is_file():
        builtin_names = {
            normalize_mod_name(Path(line.strip()).name.split(".")[0])
            for line in builtin_path.read_text().splitlines()
            if line.strip()
        }

    boot_ordered: list[str] = []
    all_shipped: list[str] = []
    shipped_set: set[str] = set()

    def visit(rel: str, target_list: list[str]) -> None:
        if rel in target_list:
            return
        for d in deps.get(rel, []):
            visit(d, target_list)
        target_list.append(rel)

    for name in BOOT_MODULES:
        rel = by_name.get(normalize_mod_name(name))
        if rel is None:
            print(f"note: boot module {name} not found, assuming built in")
            continue
        visit(rel, boot_ordered)

    for rel in boot_ordered:
        shipped_set.add(rel)
        all_shipped.append(rel)

    ondemand_ordered: list[str] = []

    def visit_ondemand(rel: str) -> None:
        if rel in shipped_set:
            return
        for d in deps.get(rel, []):
            visit_ondemand(d)
        if rel not in shipped_set:
            shipped_set.add(rel)
            ondemand_ordered.append(rel)
            all_shipped.append(rel)

    for name in ONDEMAND_MODULES:
        norm = normalize_mod_name(name)
        rel = by_name.get(norm)
        if rel is None:
            if builtin_names is not None and norm not in builtin_names:
                raise RuntimeError(
                    f"Required on-demand module {name!r} is neither a loadable module "
                    f"nor listed in {builtin_path}"
                )
            print(f"note: on-demand module {name} built in")
            continue
        visit_ondemand(rel)

    for d in EXTRA_DIRS:
        for rel in deps:
            if rel.startswith(d + "/"):
                visit_ondemand(rel)

    mod_stage = stage / "modules"
    mod_stage.mkdir(parents=True, exist_ok=True)
    for rel in all_shipped:
        src = mod_root / rel
        dst = mod_stage / strip_gz(rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix == ".gz":
            with gzip.open(src, "rb") as f_in, open(dst, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)
        else:
            shutil.copy(src, dst)

    (mod_stage / "boot.load").write_text(
        "# boot-critical modules in dependency order\n"
        + "\n".join(strip_gz(r) for r in boot_ordered)
        + "\n"
    )

    # Filtered modules.dep (decompressed paths) for /run/quicksand/modprobe.
    dep_lines = []
    for rel in all_shipped:
        mod_deps = [strip_gz(d) for d in deps.get(rel, []) if d in shipped_set]
        dep_lines.append(f"{strip_gz(rel)}: {' '.join(mod_deps)}".rstrip())
    (mod_stage / "modules.dep").write_text("\n".join(dep_lines) + "\n")

    # Filtered modules.alias restricted to shipped modules so missing
    # arch-accelerated modules aren't matched ahead of generic ones.
    shipped_names = {normalize_mod_name(Path(r).name.split(".")[0]) for r in all_shipped}
    alias_path = mod_root / "modules.alias"
    alias_lines: list[str] = []
    if alias_path.exists():
        for line in alias_path.read_text().splitlines():
            parts = line.split()
            if (
                len(parts) >= 3
                and parts[0] == "alias"
                and normalize_mod_name(parts[2]) in shipped_names
            ):
                alias_lines.append(f"alias {parts[1]} {parts[2]}")
    (mod_stage / "modules.alias").write_text("\n".join(alias_lines) + "\n")

    print(
        f"modules: {len(boot_ordered)} boot + {len(ondemand_ordered)} on-demand "
        f"({len(alias_lines)} aliases)"
    )

    shutil.copy("/work/init", stage / "init")
    os.chmod(stage / "init", 0o755)
    shutil.copy("/work/quicksand-guest-agent", stage / "quicksand-guest-agent")
    os.chmod(stage / "quicksand-guest-agent", 0o755)
    extra_apks = _stage_mkfs_tools(stage)
    for d in ("dev", "proc", "sys", "run", "newroot"):
        (stage / d).mkdir(exist_ok=True)

    initrd = out / f"quicksand-{arch}.initrd"
    with open(initrd, "wb") as f:
        find = subprocess.Popen(["find", "."], cwd=stage, stdout=subprocess.PIPE)
        cpio = subprocess.Popen(
            ["cpio", "-o", "-H", "newc", "--owner", "0:0", "--quiet"],
            cwd=stage,
            stdin=find.stdout,
            stdout=subprocess.PIPE,
        )
        assert find.stdout is not None
        find.stdout.close()
        gz = subprocess.Popen(["gzip", "-9"], stdin=cpio.stdout, stdout=f)
        assert cpio.stdout is not None
        cpio.stdout.close()
        gz.wait()
        if find.wait() or cpio.wait() or gz.returncode:
            print("cpio failed", file=sys.stderr)
            return 1

    shutil.copy("/boot/vmlinuz-virt", out / f"quicksand-{arch}.kernel")
    (out / f"quicksand-{arch}.version").write_text(kver + "\n")

    # Bundle GPL-2.0 license text and upstream source metadata for the kernel
    # and any bundled userspace utilities (such as mke2fs).
    licenses_out = out / "licenses"
    licenses_out.mkdir(exist_ok=True)
    if not GPL2_SOURCE_TEXT.exists():
        print(f"missing GPL-2.0 license text at {GPL2_SOURCE_TEXT}", file=sys.stderr)
        return 1
    apk_pkg, apk_origin = _detect_apk_package("linux-virt")
    shutil.copy(GPL2_SOURCE_TEXT, licenses_out / "COPYING")
    if LGPL21_SOURCE_TEXT.exists():
        shutil.copy(LGPL21_SOURCE_TEXT, licenses_out / "COPYING.LGPL")
    (licenses_out / "SOURCES.md").write_text(
        _format_sources_md(
            kver=kver,
            alpine_version=alpine_version,
            arch=arch,
            apk_pkg=apk_pkg,
            apk_origin=apk_origin,
            extra_components=extra_apks,
        )
    )

    for p in sorted(out.iterdir()):
        if p.is_file():
            print(f"{p.name}: {p.stat().st_size / 1e6:.1f} MB")
    return 0


def _stage_mkfs_tools(stage: Path) -> list[tuple[str, str, str, str]]:
    """Copy ``/sbin/mke2fs``, its shared libraries, and config into ``stage``.

    Returns ``(component_name, pkg_version, license_expr, origin)`` entries for
    all Alpine packages owning the staged files, for ``licenses/SOURCES.md``.
    """
    mke2fs = Path("/sbin/mke2fs")
    if not mke2fs.exists():
        return []

    staged_host_paths: list[Path] = [mke2fs]
    conf = Path("/etc/mke2fs.conf")
    if conf.exists():
        staged_host_paths.append(conf)

    ldd = subprocess.run(["ldd", str(mke2fs)], capture_output=True, text=True, check=True)
    for line in ldd.stdout.splitlines():
        line = line.strip()
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip().split()[0]
            if rhs.startswith("/"):
                staged_host_paths.append(Path(rhs))
        elif line.startswith("/"):
            staged_host_paths.append(Path(line.split()[0]))

    seen_dests: set[Path] = set()
    for host_path in staged_host_paths:
        if not host_path.exists():
            continue
        rel = host_path.relative_to("/")
        dst = stage / rel
        if dst in seen_dests:
            continue
        seen_dests.add(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(host_path.resolve(), dst)

    owners: dict[str, tuple[str, str, str, str]] = {}
    for host_path in staged_host_paths:
        if not host_path.exists():
            continue
        who = subprocess.run(
            ["apk", "info", "-q", "--who-owns", str(host_path)],
            capture_output=True,
            text=True,
        )
        if who.returncode != 0 or not who.stdout.strip():
            continue
        pkg_name = who.stdout.strip().splitlines()[0].strip()
        if pkg_name in owners:
            continue
        pkg_ver, origin = _detect_apk_package(pkg_name)
        lic = _detect_apk_license(pkg_name)
        owners[pkg_name] = (pkg_name, pkg_ver, lic, origin)

    print(f"mkfs tools: staged {len(seen_dests)} files from {len(owners)} apk package(s)")
    return [owners[k] for k in sorted(owners)]


def _detect_apk_license(name: str) -> str:
    """Return the SPDX license expression for an installed Alpine package."""
    res = subprocess.run(["apk", "info", "-e", "--license", name], capture_output=True, text=True)
    if res.returncode == 0:
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        if len(lines) >= 2:
            return lines[1]
    return "GPL-2.0-or-later"


def _detect_apk_package(name: str) -> tuple[str, str]:
    """Return ``(pkg_with_version, aports_origin)`` for an installed Alpine package.

    For example ``("linux-virt-6.18.66-r0", "linux-lts")`` because Alpine builds
    ``linux-virt`` as a subpackage of ``main/linux-lts/APKBUILD``.
    """
    pkg = name
    res = subprocess.run(["apk", "info", "-e", "-v", name], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        pkg = res.stdout.strip().splitlines()[0].strip()

    origin = name
    listed = subprocess.run(["apk", "list", "-I", name], capture_output=True, text=True)
    if listed.returncode == 0:
        for line in listed.stdout.splitlines():
            if "{" in line and "}" in line:
                candidate = line.split("{", 1)[1].split("}", 1)[0].strip()
                if candidate:
                    origin = candidate
                    break
    return pkg, origin


def _format_sources_md(
    *,
    kver: str,
    alpine_version: str,
    arch: str,
    apk_pkg: str = "linux-virt",
    apk_origin: str = "linux-lts",
    extra_components: list[tuple[str, str, str, str]] | None = None,
) -> str:
    upstream_ver = kver.split("-", 1)[0]
    major = upstream_ver.split(".", 1)[0]
    kernel_url = f"https://cdn.kernel.org/pub/linux/kernel/v{major}.x/linux-{upstream_ver}.tar.xz"
    aports_url = (
        f"https://gitlab.alpinelinux.org/alpine/aports/-/blob/"
        f"{alpine_version}-stable/main/{apk_origin}/APKBUILD"
    )
    rows = [
        f"| Linux kernel (linux-virt) | {kver} | GPL-2.0-only | {kernel_url} |",
        f"| Alpine {apk_origin} packaging (linux-virt flavor) | {apk_pkg} (Alpine {alpine_version})"
        f" | GPL-2.0-only | {aports_url} |",
    ]
    for comp_name, comp_ver, comp_lic, comp_origin in extra_components or []:
        comp_url = (
            f"https://gitlab.alpinelinux.org/alpine/aports/-/blob/"
            f"{alpine_version}-stable/main/{comp_origin}/APKBUILD"
        )
        rows.append(
            f"| {comp_name} (initramfs mkfs helper) | {comp_ver} (Alpine {alpine_version})"
            f" | {comp_lic} | {comp_url} |"
        )
    return (
        "# Bundled Open Source Components\n\n"
        f"Architecture: `{arch}` (Alpine `{alpine_version}` `{apk_pkg}`, origin `{apk_origin}`)\n\n"
        "| Component | Version | License | Source URL |\n"
        "| --- | --- | --- | --- |\n" + "\n".join(rows) + "\n"
    )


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
